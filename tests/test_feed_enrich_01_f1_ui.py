"""FEED-ENRICH-01-F1: the name of the advisory enrichment that kept a verdict off `mismatch` is stored with the verdict
and shown.

- the verdict sweep stores `{enrichment: {from, names, via}}` in the row's JSON `named_package_status` for a verdict
  the enrichment moved (`cpe_package` bridge or `alias`), and nothing for a verdict it did not move;
- the finding card says "the advisory enrichment names X (CPE bridge)" instead of "match exactly" for the first, and
  keeps the old line for the second; a finding without a stored row (judged live) shows it too;
- the Advisory tab counts the open findings kept this way.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.advisory_verdict_service import enrichment_note
from tests.feed_enrich_01_support import EnrichmentCase, JLINE_CVE, TERSER_CVE, rule

TERSER_BRIDGE = {'ecosystem': 'npm', 'package': 'html-minifier-terser', 'range': '<= 7.2.0'}
JLINE_ALIAS = {'relation': 'relocation', 'ecosystem': 'maven', 'package': 'org.jline:jline'}


class EnrichmentNoteTestCase(unittest.TestCase):
    """`enrichment_note` reads a stored row or a live result and never invents a note."""

    NOTE = {'from': 'mismatch', 'names': ['a'], 'via': [{'name': 'a', 'kind': 'alias'}]}

    def test_a_stored_row_and_a_live_result_give_the_same_note(self):
        class Row:
            named_package_status = {'enrichment': dict(self.NOTE)}
        live = {'enrichment': {'from': 'mismatch', 'names': ['a']}, 'enrichment_via': self.NOTE['via'],
                'named_package_status': None}
        self.assertEqual(enrichment_note(Row()), self.NOTE)
        self.assertEqual(enrichment_note(live), self.NOTE)

    def test_no_note_for_anything_else(self):
        class Plain:
            named_package_status = None

        class Mismatch:
            named_package_status = {'state': 'patched', 'packages': []}
        self.assertIsNone(enrichment_note(Plain()))
        self.assertIsNone(enrichment_note(Mismatch()))
        self.assertIsNone(enrichment_note({'named_package_status': None}))
        self.assertIsNone(enrichment_note({'named_package_status': {'enrichment': {'names': []}}}))


class StoredNoteTestCase(EnrichmentCase):
    PREFIX = 'fe01f1'

    def sweep(self, *findings):
        from services.advisory_verdict_service import recompute_advisory_verdicts
        stats = recompute_advisory_verdicts(self.db.session, finding_ids=[f.id for f in findings])
        self.db.session.commit()
        return stats

    def stored(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        return self.fresh(NativeFindingAdvisoryVerdict, finding.id)

    def test_the_sweep_stores_the_name_and_the_kind_of_a_bridge(self):
        finding, _verdict = self.terser()
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.sweep(finding)
        row = self.stored(finding)
        self.assertEqual(row.verdict, 'match')
        self.assertEqual(row.named_package_status, {'enrichment': {
            'from': 'mismatch', 'names': ['html-minifier-terser'],
            'via': [{'name': 'html-minifier-terser', 'kind': 'cpe_package'}]}})
        self.assertEqual([p['name'] for p in row.advisory_packages], ['html-minifier'], 'stored packages unchanged')

    def test_the_sweep_stores_the_kind_of_an_alias(self):
        finding, _verdict = self.jline()
        self.enrich(rule(JLINE_CVE, 'alias', JLINE_ALIAS, ecosystem='maven', package='jline:jline'))
        self.sweep(finding)
        note = enrichment_note(self.stored(finding))
        self.assertEqual((note['names'], note['via']), (['org.jline:jline'], [{'name': 'org.jline:jline',
                                                                              'kind': 'alias'}]))

    def test_a_verdict_the_enrichment_did_not_move_stores_no_note(self):
        plain = self.finding('html-minifier', '4.0.0', cve=TERSER_CVE, ecosystem='npm')
        self.intel(TERSER_CVE, 'npm', 'html-minifier', '<= 4.0.0')
        unmoved, _verdict = self.terser()      # a mismatch, and no enrichment row at all
        self.sweep(plain, unmoved)
        self.assertEqual(self.stored(plain).verdict, 'match')
        self.assertIsNone(self.stored(plain).named_package_status)
        self.assertEqual(self.stored(unmoved).verdict, 'mismatch')
        self.assertIsNone(enrichment_note(self.stored(unmoved)))

    def test_a_note_goes_when_the_enrichment_does(self):
        finding, _verdict = self.terser()
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.sweep(finding)
        self.assertIsNotNone(enrichment_note(self.stored(finding)))
        self._clear_enrichment()
        self.sweep(finding)
        row = self.stored(finding)
        self.assertEqual(row.verdict, 'mismatch')
        self.assertIsNone(enrichment_note(row))


class DisplayTestCase(EnrichmentCase):
    PREFIX = 'fe01f1'

    def page(self, url):
        self.db.session.remove()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True
        response = client.get(url)
        self.assertEqual(response.status_code, 200)
        return response.data.decode()

    def sweep(self, *findings):
        from services.advisory_verdict_service import recompute_advisory_verdicts
        recompute_advisory_verdicts(self.db.session, finding_ids=[f.id for f in findings])
        self.db.session.commit()

    def test_the_card_names_the_bridge_that_made_the_match(self):
        finding, _verdict = self.terser()
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.sweep(finding)
        html = self.page(f'/finding/{finding.id}')
        self.assertIn('data-enrichment-match="html-minifier-terser"', html)
        self.assertIn('data-enrichment-name="html-minifier-terser"', html)
        self.assertIn('the advisory enrichment names', html)
        self.assertIn('(CPE bridge)', html)
        self.assertNotIn('match exactly', html)

    def test_the_card_names_the_alias(self):
        finding, _verdict = self.jline()
        self.enrich(rule(JLINE_CVE, 'alias', JLINE_ALIAS, ecosystem='maven', package='jline:jline'))
        self.sweep(finding)
        html = self.page(f'/finding/{finding.id}')
        self.assertIn('data-enrichment-match="org.jline:jline"', html)
        self.assertIn('(package alias)', html)

    def test_a_match_by_name_keeps_the_old_line(self):
        plain = self.finding('html-minifier', '4.0.0', cve=TERSER_CVE, ecosystem='npm')
        self.intel(TERSER_CVE, 'npm', 'html-minifier', '<= 4.0.0')
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))      # present, but the name needs no help
        self.sweep(plain)
        html = self.page(f'/finding/{plain.id}')
        self.assertIn('match exactly', html)
        self.assertNotIn('data-enrichment-match', html)

    def test_a_mismatch_the_enrichment_did_not_move_shows_no_enrichment_text(self):
        finding, _verdict = self.terser()
        self.sweep(finding)
        html = self.page(f'/finding/{finding.id}')
        self.assertNotIn('data-enrichment-match', html)
        self.assertNotIn('the advisory enrichment names', html)

    def test_a_finding_judged_live_shows_the_name_too(self):
        finding = self.finding('html-minifier-terser', '7.2.0', cve=TERSER_CVE, ecosystem='npm')
        self.intel(TERSER_CVE, 'npm', 'html-minifier', '<= 4.0.0')       # no stored verdict row
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.db.session.commit()
        html = self.page(f'/finding/{finding.id}')
        self.assertIn('data-enrichment-match="html-minifier-terser"', html)

    def test_the_advisory_tab_counts_the_open_findings_kept_off_mismatch(self):
        moved, _verdict = self.terser()
        closed = self.finding('html-minifier-terser', '7.2.0', cve=TERSER_CVE, ecosystem='npm', open_=False)
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.sweep(moved, closed)
        self.assertEqual(enrichment_note(self.fresh_verdict(closed))['names'], ['html-minifier-terser'])
        self.assertEqual(self.count_kept(), 1, 'a closed finding is not counted')
        html = self.page('/config/settings/advisory')
        self.assertIn('data-enrichment-kept="1"', html)
        self.assertIn('1 open finding is kept off mismatch by the advisory enrichment', html)

    def fresh_verdict(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        return self.fresh(NativeFindingAdvisoryVerdict, finding.id)

    def count_kept(self):
        from routes.config import _enrichment_kept_count
        return _enrichment_kept_count()

    def test_the_advisory_tab_without_enrichment_draws_no_line(self):
        finding, _verdict = self.terser()
        self.sweep(finding)
        self.assertEqual(self.count_kept(), 0)
        self.assertNotIn('data-enrichment-kept', self.page('/config/settings/advisory'))


if __name__ == '__main__':
    unittest.main()
