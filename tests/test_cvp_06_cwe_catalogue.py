"""
CVP-06: the bundled MITRE CWE catalogue replaces the hand-written CWE_NAMES.

Pins that every CWE the 2026-09-26 dump's findings carry resolves by name, an
unknown number is not an error, the short names the UI has used since FDI-09
are unchanged, every CWE Top 25 id is in the catalogue, the attribution MITRE
asks for is there and reaches the CVE page, the generator's short-name rule,
and the file's size.
"""
import os
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Every distinct CWE on a finding in the 2026-09-26 production dump (measured 2026-09-28).
DUMP_CWES = (16, 1004, 1173, 1333, 134, 201, 250, 259, 269, 276, 310, 328, 352, 353, 359, 434, 470, 489, 497, 532,
             566, 601, 615, 624, 668, 673, 704, 732, 79, 798, 82, 829, 89, 915, 939)

#: The short names that were CWE_NAMES before CVP-06 (a sample; the generator carries all 39).
FORMER_SHORT_NAMES = {79: 'Cross-site scripting', 89: 'SQL injection', 502: 'Deserialization of untrusted data',
                      16: 'Configuration', 1333: 'Inefficient regular expression (ReDoS)', 798: 'Hard-coded credentials'}


class CatalogueTest(unittest.TestCase):

    def test_every_cwe_in_the_dump_resolves(self):
        from services.cwe_catalog import official_name, short_name
        unresolved = [n for n in DUMP_CWES if not official_name(n) or not short_name(n)]
        self.assertEqual(unresolved, [])

    def test_an_unknown_or_missing_number_is_not_an_error(self):
        from services.cwe_catalog import entry, official_name
        from services.threat_assessment_service import cwe_label
        for value in (999999, None, 'abc', ''):
            with self.subTest(value=value):
                self.assertIsNone(entry(value))
                self.assertEqual(official_name(value), '')
                self.assertEqual(cwe_label(value), '')

    def test_the_short_names_the_ui_used_are_unchanged(self):
        from services.threat_assessment_service import cwe_label
        for number, name in FORMER_SHORT_NAMES.items():
            self.assertEqual(cwe_label(number), name)
        from scripts.build_cwe_catalog import SHORT_NAMES
        self.assertEqual(len(SHORT_NAMES), 39)
        for number, name in SHORT_NAMES.items():
            self.assertEqual(cwe_label(number), name, number)

    def test_a_long_official_name_gets_its_quoted_alias_as_short_name(self):
        from services.cwe_catalog import entry
        self.assertEqual(entry(88)['short'], 'Argument Injection')      # "... in a Command ('Argument Injection')"
        self.assertEqual(entry(59)['short'], 'Link Following')
        e = entry(943)                                                   # no quoted alias: the name itself
        self.assertEqual(e['short'], e['name'])

    def test_every_top25_id_is_in_the_catalogue(self):
        from services.cwe_catalog import entry
        from services.threat_assessment_service import CWE_TOP25
        self.assertEqual([n for n in CWE_TOP25 if entry(n) is None], [])

    def test_version_and_attribution(self):
        from services.cwe_catalog import attribution, version
        ver, when = version()
        self.assertTrue(ver and when)
        self.assertIn("MITRE Corporation", attribution())
        self.assertIn("termsofuse", attribution())

    def test_the_bundled_file_is_small(self):
        size = os.path.getsize(os.path.join(ROOT, "services", "data", "cwe_catalog.json"))
        self.assertLess(size, 1_000_000)

    def test_the_generator(self):
        from scripts.build_cwe_catalog import build
        xml = b"""<?xml version="1.0"?><Weakness_Catalog Name="CWE" Version="9.9" Date="2030-01-01"
          xmlns="http://cwe.mitre.org/cwe-7"><Weaknesses>
          <Weakness ID="89" Name="Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"
            Abstraction="Base" Status="Stable"><Description>The product builds SQL. Second sentence.</Description></Weakness>
          <Weakness ID="5000" Name="Something Long ('Nice Alias')" Abstraction="Base" Status="Draft">
            <Description>Only one sentence</Description></Weakness>
          </Weaknesses><Categories><Category ID="16" Name="Configuration" Status="Obsolete">
            <Summary>Weaknesses in this category are typically introduced during configuration.</Summary></Category>
          </Categories></Weakness_Catalog>"""
        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as fh:
            fh.write(xml)
        try:
            catalog = build(fh.name)
        finally:
            os.unlink(fh.name)
        self.assertEqual((catalog['version'], catalog['date']), ('9.9', '2030-01-01'))
        c = catalog['cwes']
        self.assertEqual(c['89']['short'], 'SQL injection')          # curated wins over the alias
        self.assertEqual(c['5000']['short'], 'Nice Alias')          # else the quoted alias
        self.assertEqual(c['89']['description'], 'The product builds SQL.')
        self.assertEqual(c['16']['kind'], 'category')


class PageTest(unittest.TestCase):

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
            from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest,
                                       NativeFinding)
            admin = User(id="admin_cvp06", name="Admin CVP06", email="admin_cvp06@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type CVP06")
            db.session.add(pt)
            tool = NativeScanTool.query.filter_by(name="Semgrep").first() or NativeScanTool(name="Semgrep")
            db.session.add(tool)
            db.session.flush()
            prod = NativeProject(name="cvp06", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            env = NativeEnvironment(name="prod", product_id=prod.id)
            db.session.add(env)
            db.session.flush()
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(t)
            db.session.flush()
            db.session.add(NativeFinding(test_id=t.id, title="t", severity="High", date=date.today(),
                                         cve="CVE-2026-60606", cwe="287", description="d", active=True))
            db.session.commit()
            cls.admin_id = admin.id
            db.session.remove()

    def test_the_page_shows_the_official_name_and_the_attribution(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True
        html = self.client.get("/cve/CVE-2026-60606").data.decode("utf-8")
        self.assertIn("Improper Authentication", html)
        self.assertIn("MITRE CWE 4.20", html)
        self.assertIn("data-cwe-attribution", html)


if __name__ == "__main__":
    unittest.main()
