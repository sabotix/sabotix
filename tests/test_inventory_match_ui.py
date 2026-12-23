"""SBOM-01 phase 3 (Inventory Watch): the screens. Render tests only; there are no browser tests.

Plan: internal plan SBOM-01. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inventory_match_ui.py tests/test_perf_review_finding_nplus.py -q -n 2`.

- the finding page of an Inventory Watch finding says "Created by Inventory Watch" and shows the evidence (package,
  version, ecosystem, the list's date and scanner, the advisory ids, the range, the fixed version), one line per run a
  scanner did not confirm, and "In review" while its review case is open;
- a scanner finding Inventory Watch verified says "First found by Inventory Watch on D; verified by <scanner>" and links
  to the closed finding, which links back; a note a person typed with the same words makes no card;
- the Relocated risk page's derived table names the kind;
- the RETRO preview page draws its figures as tables (by scanner and ecosystem, held back, not matched, KEV) and the
  sample rows carry the list's date;
- the review queue labels the case and links the finding;
- an ordinary finding costs the finding page no statement for any of this.
"""
import html
import json
import os
import sys
from datetime import date, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
from tests.inventory_match_support import DC, TRIVY, now
from tests.test_inventory_match_lifecycle import CVE, _Base


class _UiBase(_Base):

    def setUp(self):
        super().setUp()
        self.admin.locale = 'en'
        self.db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def _page(self, url):
        resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200, url)
        return resp.get_data(as_text=True)

    def _finding_page(self, finding):
        return self._page(f'/finding/{finding.id}')


class DerivedFindingPageTest(_UiBase):

    def test_created_by_and_the_evidence(self):
        finding = self._opened(age_days=10, fixed='1.0.1')
        created = json.loads(self._events(finding.id, 'inventory_match_created')[0].payload_json)
        page = self._finding_page(finding)
        self.assertIn('data-inventory-watch="derived"', page)
        self.assertIn('Created by Inventory Watch', page)
        self.assertIn('left-pad 1.0.0', page)
        self.assertIn('npm', page.split('data-inventory-watch-package', 1)[1][:300])
        listed = page.split('data-inventory-watch-list', 1)[1][:200]
        self.assertIn(DC, listed)
        self.assertIn(date.today().isoformat(), listed)
        advisories = page.split('data-inventory-watch-advisories', 1)[1][:600]
        self.assertIn('GHSA-7001', advisories)
        self.assertIn(f'/cve/{CVE}', advisories)
        self.assertTrue(created['ranges'], created)
        self.assertIn(html.escape('; '.join(created['ranges'])),
                      page.split('data-inventory-watch-range', 1)[1][:300])
        self.assertIn('1.0.1', page.split('data-inventory-watch-fixed', 1)[1][:200])

    def test_unconfirmed_runs_and_the_review_state(self):
        finding = self._opened(age_days=10)
        page = self._finding_page(finding)
        self.assertIn(f'Not confirmed by {DC} (run {date.today().isoformat()})',
                      page.split('data-inventory-watch-unconfirmed', 1)[1][:400])
        self.assertNotIn('data-inventory-watch-review', page, 'one run is no review')
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.assertEqual(self._pass()['review'], 1)
        page = self._finding_page(finding)
        self.assertGreaterEqual(page.split('data-inventory-watch-unconfirmed', 1)[1][:800].count('<li>'), 2)
        review = page.split('data-inventory-watch-review', 1)[1][:400]
        self.assertIn('In review', review)
        self.assertIn('type=inventory_unconfirmed', review)

    def test_a_verified_derived_finding_links_the_scanner_finding(self):
        finding = self._opened(age_days=0)
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        self.assertEqual(self._pass()['verified'], 1)
        page = self._finding_page(finding)
        verified = page.split('data-inventory-watch-verified-by', 1)[1][:500]
        self.assertIn(f'/finding/{scanner.id}', verified)
        self.assertIn(DC, verified)

    def test_a_card_without_events_still_names_the_package(self):
        finding = self._opened(age_days=10)
        from models.native import NativeFindingLifecycleEvent
        self.db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=finding.id).delete()
        self.db.session.commit()
        page = self._finding_page(finding)
        self.assertIn('Created by Inventory Watch', page)
        self.assertIn('left-pad 1.0.0', page)
        self.assertNotIn('data-inventory-watch-unconfirmed', page)
        self.assertNotIn('data-inventory-watch-range', page)


class VerifiedScannerFindingPageTest(_UiBase):

    def test_first_found_by_inventory_watch_and_the_link(self):
        finding = self._opened(age_days=0)
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        self._pass()
        finding = self._findings(self.inv.KIND)[0]
        page = self._finding_page(scanner)
        self.assertIn('data-inventory-watch="verified"', page)
        line = page.split('data-inventory-watch-verified>', 1)[1][:600]
        self.assertIn(f'First found by Inventory Watch on {finding.date.isoformat()}; verified by {DC}', line)
        self.assertIn(f'/finding/{finding.id}', line)

    def test_a_note_a_person_typed_makes_no_card(self):
        from models.native import NativeNote
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        self.db.session.add(NativeNote(entry='First found by Inventory Watch on 2026-01-01; verified by someone.',
                                       date=now(), private=False, finding_id=scanner.id))
        self.db.session.commit()
        page = self._finding_page(scanner)
        self.assertNotIn('data-inventory-watch', page)

    def test_an_ordinary_finding_has_no_card(self):
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        self.assertNotIn('data-inventory-watch', self._finding_page(scanner))


class StatementBudgetTest(_UiBase):
    """The card reads nothing for an ordinary finding; the finding page's own ceiling is in
    tests/test_perf_review_finding_nplus.py."""

    def test_an_ordinary_finding_costs_no_statement(self):
        from models.native import NativeFinding, NativeNote
        from services import inventory_match_view_service as view
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        self.db.session.add(NativeNote(entry='an ordinary note', date=now(), private=False, finding_id=scanner.id))
        self.db.session.commit()
        finding = self.db.session.get(NativeFinding, scanner.id)
        notes = [{'entry': 'an ordinary note'}]
        with sql_counter.statements(self.db.engine) as seen:
            self.assertIsNone(view.finding_card(self.db.session, finding, notes))
        self.assertEqual(list(seen), [])

    def test_the_lookup_issues_no_statement_inside_the_finding_page(self):
        """The card's lookup, measured where the page calls it (the page's own count moves with its caches between two
        requests, so two whole-page counts are no comparison)."""
        from services import inventory_match_view_service as view
        real = view.finding_card
        spent = []

        def measured(session, finding, notes=None):
            with sql_counter.statements(self.db.engine) as seen:
                card = real(session, finding, notes)
            spent.append((len(seen), card))
            return card

        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        url = f'/finding/{scanner.id}'
        self.client.get(url)
        with mock.patch('services.inventory_match_view_service.finding_card', measured):
            self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(spent, [(0, None)])


class KindLabelTest(_UiBase):

    def test_the_derived_table_names_the_kind(self):
        finding = self._opened(age_days=10)
        page = self._page('/advisory/relocated-risk')
        row = page.split(f'data-derived-id="{finding.id}"', 1)[1][:1800]
        self.assertIn('data-derived-kind="inventory_match"', page)
        self.assertIn('Inventory Watch', row)
        self.assertIn('from a kept component list', row)
        self.assertNotIn('on the wrong package', row.split('data-derived-kind-label', 1)[1][:300])

    def test_the_other_kinds_keep_their_labels(self):
        from services import derived_finding_service as derived
        self.assertEqual(derived.INVENTORY_KIND_LABEL, 'Inventory Watch')
        self.assertIn(derived.DERIVED_KIND_INVENTORY, derived.DERIVED_KINDS)


class RetroPreviewPageTest(_UiBase):

    def _fill(self):
        from models.native import NativeVulnIntel
        self.scan([('npm', '', 'left-pad', '1.0.0'), ('pypi', '', 'requests', '2.0.0')], tool=DC)
        self.scan([('npm', '', 'stale-lib', '1.0.0')], tool=TRIVY, scan_date=date.today() - timedelta(days=45))
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad', created_at=now() - timedelta(days=10))
        self.advisory('GHSA-7002', 'CVE-2024-7002', 'pypi', 'requests', rng='== 2.0.0')
        self.advisory('GHSA-7003', 'CVE-2024-7003', 'npm', 'stale-lib')
        self.advisory('GHSA-7004', None, 'npm', 'left-pad')
        self.db.session.add(NativeVulnIntel(cve='CVE-2024-7002', kev_listed=True))
        self.db.session.commit()

    def test_the_preview_draws_its_figures_as_tables(self):
        from services import retro_service
        self._fill()
        with self.app.test_request_context('/'):
            retro_service.preview('inventory_matches', self.admin)
        page = self._page('/config/retroactive-actions/')
        card = page.split('data-retro-kind="inventory_matches"', 1)[1].split('data-retro-kind="', 1)[0]
        self.assertIn('data-retro-metric-blocks', card)
        for key in ('opened', 'scanner', 'ecosystem', 'held', 'flags', 'not_matched'):
            self.assertIn(f'data-retro-block="{key}"', card)
        by_scanner = card.split('data-retro-block="scanner"', 1)[1][:500]
        self.assertIn(DC, by_scanner)
        by_ecosystem = card.split('data-retro-block="ecosystem"', 1)[1][:500]
        self.assertIn('npm', by_ecosystem)
        self.assertIn('pypi', by_ecosystem)
        opened = card.split('data-retro-block="opened"', 1)[1][:900]
        self.assertIn('In the CISA KEV catalogue', opened)
        held = card.split('data-retro-block="held"', 1)[1][:900]
        self.assertIn('The component list is older than 30 days', held)
        not_matched = card.split('data-retro-block="not_matched"', 1)[1][:600]
        self.assertIn('Advisory matches without a CVE', not_matched)
        self.assertIn('data-retro-inventory', card)
        self.assertIn(f'component list of {date.today().isoformat()}', card)

    def test_the_figures_match_the_metrics(self):
        from services import retro_service
        from services.retro_inventory_matches import InventoryMatchKind
        self._fill()
        with self.app.test_request_context('/'):
            run = retro_service.preview('inventory_matches', self.admin)
        blocks = {b['key']: b['rows'] for b in InventoryMatchKind().metric_blocks(json.loads(run.metrics_json))}
        self.assertEqual(dict(blocks['scanner']), {DC: 2})
        self.assertEqual(dict(blocks['ecosystem']), {'npm': 1, 'pypi': 1})
        self.assertEqual(blocks['opened'][3][1], 1, 'one KEV CVE')
        self.assertEqual(blocks['opened'][0][1], run.eligible_count)


class ReviewQueueTest(_UiBase):

    def test_the_case_is_labelled_and_links_the_finding(self):
        finding = self._opened(age_days=10)
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.assertEqual(self._pass()['review'], 1)
        page = self._page('/review-queue')
        self.assertIn('Inventory Watch finding not confirmed by the scanner', page)
        self.assertIn(f'/finding/{finding.id}', page)
        self.assertIn('Not confirmed by', page)
        filtered = self._page('/review-queue?type=inventory_unconfirmed')
        self.assertIn(f'/finding/{finding.id}', filtered)
