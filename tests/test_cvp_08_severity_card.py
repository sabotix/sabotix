"""CVP-08 — the CVE page's Severity card: scores, the primary choice, source advisories.

Plan: internal plan CVP-08. The fixture below mirrors
production's CVE-2023-44487 (three GitHub advisories and two Go advisories, no
NVD record, a Dependency-Check finding scored 7.5):

* GHSA-qppj-fm5r-hxr3: CVSS 4.0 .../VA:L/.../E:A (6.9) and CVSS 3.1 A:L/E:H (5.3)
* GHSA-vx74-f528-fxqg and GHSA-xpw8-rcwv-8f8p: CVSS 3.1 A:H (7.5)

`MergeTest` and `ScannerScoreTest` are pure; `SeverityCardPageTest` renders the page.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

V40 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:A'
V31_LOW = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L/E:H'
V31_HIGH = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H'
T0 = datetime(2026, 9, 1, tzinfo=timezone.utc)


def row(source, cvss=None, cve='CVE-2023-44487', **kw):
    return dict(cve=cve, source=source, cvss=cvss or [], updated_at=T0, seen_at=T0, **kw)


def ghsa(version, vector):
    return {'version': version, 'score': None, 'vector': vector, 'provider': 'ghsa'}


def rapid_reset_rows():
    return [
        row('advisory:GHSA-qppj-fm5r-hxr3', cvss=[ghsa('4.0', V40), ghsa('3.1', V31_LOW)]),
        row('advisory:GHSA-vx74-f528-fxqg', cvss=[ghsa('3.1', V31_HIGH)]),
        row('advisory:GHSA-xpw8-rcwv-8f8p', cvss=[ghsa('3.1', V31_HIGH)]),
        row('advisory:GO-2023-2102'),
        row('advisory:GO-2023-2153'),
    ]


class MergeTest(unittest.TestCase):

    def merge(self, rows):
        from services.cve_record_service import merge
        return merge('CVE-2023-44487', rows).cvss

    def test_feed_vectors_get_their_computed_base_score_and_rating(self):
        cvss = self.merge(rapid_reset_rows())
        self.assertEqual([(c.version, c.score, c.severity) for c in cvss],
                         [('4.0', 6.9, 'Medium'), ('3.1', 7.5, 'High'), ('3.1', 5.3, 'Medium')])
        self.assertTrue(all(c.score_computed for c in cvss))

    def test_without_an_nvd_entry_nothing_is_primary(self):
        self.assertFalse(any(c.primary for c in self.merge(rapid_reset_rows())))

    def test_every_advisory_behind_a_shared_vector_is_kept(self):
        cvss = self.merge(rapid_reset_rows())
        by_vector = {c.vector: c.sources for c in cvss}
        self.assertEqual(by_vector[V31_HIGH], ['advisory:GHSA-vx74-f528-fxqg', 'advisory:GHSA-xpw8-rcwv-8f8p'])
        self.assertEqual(by_vector[V40], ['advisory:GHSA-qppj-fm5r-hxr3'])
        # Row order does not change the result.
        self.assertEqual([(c.vector, c.sources) for c in self.merge(list(reversed(rapid_reset_rows())))],
                         [(c.vector, c.sources) for c in cvss])

    def test_a_score_the_source_gave_wins_over_the_computed_one(self):
        rows = [row('advisory:GHSA-vx74-f528-fxqg',
                    cvss=[{'version': '3.1', 'score': 7.0, 'severity': 'High', 'vector': V31_HIGH, 'provider': 'ghsa'}])]
        entry = self.merge(rows)[0]
        self.assertEqual((entry.score, entry.score_computed), (7.0, False))

    def test_a_vector_that_cannot_be_scored_stays_unscored(self):
        rows = [row('advisory:GHSA-aaaa-bbbb-cccc', cvss=[ghsa('2.0', 'AV:N/AC:L/Au:N/C:P/I:P/A:P')])]
        entry = self.merge(rows)[0]
        self.assertEqual((entry.score, entry.severity, entry.score_computed), (None, '', False))

    def test_with_an_nvd_entry_it_is_primary_as_before(self):
        rows = rapid_reset_rows() + [row('dependency_check', cvss=[
            {'version': '3.1', 'score': 7.5, 'severity': 'HIGH', 'vector': V31_HIGH, 'provider': 'nvd'}])]
        cvss = self.merge(rows)
        self.assertEqual((cvss[0].provider, cvss[0].primary, cvss[0].score_computed), ('nvd', True, False))
        self.assertEqual(sum(c.primary for c in cvss), 1)
        # The GHSA advisories that published NVD's vector are kept on NVD's entry.
        self.assertEqual(cvss[0].sources, ['dependency_check', 'advisory:GHSA-vx74-f528-fxqg',
                                           'advisory:GHSA-xpw8-rcwv-8f8p'])


class ScannerScoreTest(unittest.TestCase):
    """Plan decision 3: the scanner's score never disappears from the card."""

    def attach(self, entries, score, tool='Dependency Check Scan'):
        from services.cve_page_service import attach_scanner_score
        return attach_scanner_score(entries, score, tool)

    def entries(self):
        from services.cve_record_service import merge
        return merge('CVE-2023-44487', rapid_reset_rows()).cvss

    def test_one_entry_with_the_same_score_lists_the_scanner(self):
        entries = self.attach(self.entries(), 7.5)
        self.assertEqual(len(entries), 3)
        high = next(e for e in entries if e.vector == V31_HIGH)
        self.assertEqual(high.also_reported_by, ['Dependency Check Scan'])

    def test_a_score_no_entry_carries_is_its_own_entry(self):
        entries = self.attach(self.entries(), 8.1)
        self.assertEqual(len(entries), 4)
        scanner = entries[-1]
        self.assertEqual((scanner.score, scanner.severity, scanner.vector, scanner.provider, scanner.primary),
                         (8.1, 'High', '', 'Dependency Check Scan', False))

    def test_without_a_scanner_score_nothing_changes(self):
        entries = self.entries()
        self.assertEqual(self.attach(entries, None), entries)

    def test_without_entries_the_scanner_score_is_the_only_one(self):
        entries = self.attach([], 7.5)
        self.assertEqual([(e.score, e.provider) for e in entries], [(7.5, 'Dependency Check Scan')])


class SeverityCardPageTest(unittest.TestCase):
    CVE = 'CVE-2026-48087'

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeScanTool,
                                       NativeTest, NativeFinding)
            from services.cve_record_service import upsert_source_records
            admin = User(id="admin_cvp08", name="Admin CVP08", email="admin_cvp08@test.com")
            admin.role = "admin"
            db.session.add(admin)
            portfolio = NativeProduct(name="Type CVP08")
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name="cvp08-alpha", prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name="prod", project_id=None, product_id=project.id)
            dc = NativeScanTool.query.filter_by(name="Dependency Check Scan").first() or NativeScanTool(
                name="Dependency Check Scan")
            db.session.add_all([env, dc])
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=dc.id, scan_date=date.today())
            db.session.add(test)
            db.session.flush()
            db.session.add(NativeFinding(
                test_id=test.id, title=f"{cls.CVE} in golang.org/x/net", severity="High", cve=cls.CVE,
                date=date.today(), component_name="golang.org/x/net", component_version="0.7.0",
                description="HTTP/2 rapid reset.", cvssv3_score=7.5, active=True, false_p=False,
                duplicate=False, out_of_scope=False, risk_accepted=False))
            upsert_source_records(db.session, [dict(r, cve=cls.CVE) for r in (
                {'source': 'advisory:GHSA-qppj-fm5r-hxr3', 'cvss': [ghsa('4.0', V40), ghsa('3.1', V31_LOW)]},
                {'source': 'advisory:GHSA-vx74-f528-fxqg', 'cvss': [ghsa('3.1', V31_HIGH)]},
                {'source': 'advisory:GHSA-xpw8-rcwv-8f8p', 'cvss': [ghsa('3.1', V31_HIGH)]},
            )])
            db.session.commit()
            cls.admin_id = admin.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_id)
            sess["_fresh"] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def card(self):
        html = self.client.get(f"/cve/{self.CVE}").data.decode("utf-8")
        start = html.index('data-section="severity"')
        return html[start:html.index('</section>', start)]

    def test_the_card_matches_the_acceptance(self):
        card = self.card()
        self.assertNotIn("Primary", card)
        self.assertNotIn("Secondary", card)
        for score in ("6.9", "5.3", "7.5"):
            self.assertIn(f">{score}<", card)
        for advisory in ("GHSA-qppj-fm5r-hxr3", "GHSA-vx74-f528-fxqg", "GHSA-xpw8-rcwv-8f8p"):
            self.assertIn(advisory, card)
        self.assertIn("Also reported by Dependency Check Scan", card)
        self.assertNotIn("Vector not recorded", card)
        self.assertNotIn("Score not computed", card)

    def test_more_than_three_advisories_show_the_first_three_and_a_count(self):
        from services.cve_page_service import advisory_line
        sources = [f'advisory:GHSA-aaaa-bbbb-000{i}' for i in range(5)]
        self.assertEqual(advisory_line(sources),
                         'GHSA-aaaa-bbbb-0000, GHSA-aaaa-bbbb-0001, GHSA-aaaa-bbbb-0002 +2')
        self.assertEqual(advisory_line(['dependency_check', 'advisory:GHSA-aaaa-bbbb-0000']),
                         'Dependency-Check, GHSA-aaaa-bbbb-0000')


if __name__ == "__main__":
    unittest.main()
