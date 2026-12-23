"""CPE-02 part 10 — the CPE check's readiness card (Settings → Advisory → CPE check).

Plan: internal plan CPE-02, §4 ("Readiness"). The card says what the check has to work
with and what it found: NVD coverage by source and freshness, the advisory data's freshness, where fix releases are
read from (and "fix_invariant is blind" when nowhere), the scanner evidence's coverage, repository data, results and
blind reasons, labels and precision per basis, the brake and the last runs. Its state is `ready`, `incomplete` or
`blind`.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_finding_card import CpeUiCase  # noqa: E402

PAGE = '/config/settings/advisory'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _ReadinessCase(CpeUiCase):

    def setUp(self):
        super().setUp()
        for key in ('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'CPE_NVD_FETCH_ENABLED'):
            self.settings.set(key, 'false')

    def tearDown(self):
        for key in ('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'CPE_NVD_FETCH_ENABLED'):
            self.settings.set(key, 'false')
        self.clear_map()
        super().tearDown()

    def ready_setup(self):
        """Everything present: a fresh NVD record for the CVE in scope, a fresh advisory download, a route to the
        public registry, evidence on the open finding and a stored dry run."""
        from models.native import NativeFinding, NativeNvdCve, NativeVulnIntelIngestLog
        from services import cpe_check_service as ccs
        finding = self.finding('CVE-2026-60001')
        self.db.session.query(NativeFinding).filter_by(id=finding.id).update(
            {'scanner_evidence': {'v': 1, 'vuln_source': 'NVD', 'matched_known': True}})
        self.db.session.add(NativeNvdCve(cve='CVE-2026-60001', source='api', vuln_status='Analyzed',
                                         checked_at=_now(), fetched_at=_now(), app_matches=[], app_products=[],
                                         app_product_count=1, record_sha256='a' * 64))
        self.db.session.add(NativeVulnIntelIngestLog(source='advisory', mode='auto', record_count=1, created_at=_now()))
        self.db.session.commit()
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')
        ccs.store_dry_run_summary(self.db.session, trigger=ccs.DRY_RUN_MANUAL)
        return finding

    def readiness(self):
        from services.cpe_check_service import readiness
        return readiness(self.db.session, settings=self.settings)

    def add_map(self, *, upload=0, feed=2):
        """Rows in the NVD product map (CPE-02-F4); tearDown clears them."""
        from models.native import NativeNvdProductCve as M
        now = _now()
        for i in range(feed):
            self.db.session.add(M(product='minio:minio', cve=f'CVE-2021-0000{i}', app_product_count=1,
                                  source='feed:12', as_of=now))
        for i in range(upload):
            self.db.session.add(M(product='facebook:thrift', cve=f'CVE-2020-0000{i}', app_product_count=1,
                                  source='upload', as_of=now))
        self.db.session.commit()

    def clear_map(self):
        from models.native import NativeNvdProductCve as M
        self.db.session.rollback()
        self.db.session.query(M).delete()
        self.db.session.commit()


class StateTestCase(_ReadinessCase):

    def test_ready_when_every_input_is_there(self):
        self.ready_setup()
        state = self.readiness()
        self.assertEqual((state['state'], state['gaps']), ('ready', []), state)
        self.assertEqual(state['nvd'], {'in_scope': 1, 'from_nvd': 1, 'scanner_only': 0, 'missing': 0,
                                        'refresh_on': False, 'stale': 0, 'oldest_check': state['nvd']['oldest_check']})
        self.assertEqual(state['artifacts']['routes'], {'maven': 'public', 'pypi': 'public'})
        self.assertEqual(state['evidence'], {'open_dc': 1, 'with_evidence': 1, 'without': 0, 'nvd_source': 1})

    def test_blind_without_any_way_to_read_a_release(self):
        self.ready_setup()
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'false')
        state = self.readiness()
        self.assertEqual(state['state'], 'blind')
        self.assertIn('artifacts_blind', state['gaps'])
        self.assertEqual(state['artifacts']['routes'], {'maven': 'none', 'pypi': 'none'})

    def test_blind_without_any_nvd_data_for_the_cves_in_scope(self):
        from models.native import NativeNvdCve
        self.ready_setup()
        self.db.session.query(NativeNvdCve).delete()
        self.db.session.commit()
        state = self.readiness()
        self.assertEqual(state['state'], 'blind')
        self.assertEqual((state['nvd']['missing'], state['nvd']['from_nvd']), (1, 0))

    def test_incomplete_when_an_input_is_missing(self):
        from models.native import NativeFinding
        self.ready_setup()
        extra = self.finding('CVE-2026-60002')   # no NVD record, no scanner evidence
        state = self.readiness()
        self.assertEqual(state['state'], 'incomplete')
        self.assertEqual(sorted(state['gaps']), ['evidence_missing', 'nvd_missing'])
        self.assertEqual(state['evidence']['without'], 1)
        self.db.session.query(NativeFinding).filter_by(id=extra.id).update({'active': False, 'false_p': True})
        self.db.session.commit()
        self.assertEqual(self.readiness()['state'], 'ready')

    def test_a_stale_nvd_record_counts_only_while_a_refresh_is_on(self):
        from models.native import NativeNvdCve
        self.ready_setup()
        self.db.session.query(NativeNvdCve).update({'checked_at': _now() - timedelta(days=9)})
        self.db.session.commit()
        self.assertEqual(self.readiness()['nvd']['stale'], 0)
        self.settings.set('CPE_NVD_FETCH_ENABLED', 'true')
        state = self.readiness()
        self.assertEqual(state['nvd']['stale'], 1)
        self.assertIn('nvd_stale', state['gaps'])

    def test_a_stale_advisory_download(self):
        from models.native import NativeVulnIntelIngestLog
        self.ready_setup()
        self.db.session.query(NativeVulnIntelIngestLog).update({'created_at': _now() - timedelta(days=8)})
        self.db.session.commit()
        state = self.readiness()
        self.assertTrue(state['advisory']['stale'])
        self.assertEqual(state['gaps'], ['advisory_stale'])

    def test_the_brake(self):
        from models.native import NativeFindingAdvisoryVerdict
        finding = self.ready_setup()
        self.assertFalse(self.readiness()['brake']['engaged'])
        self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).update(
            {'cpe_auto_action': 'human_reopened'})
        self.db.session.commit()
        state = self.readiness()
        self.assertEqual(state['brake'], {'engaged': True, 'reopened': 1})
        self.assertIn('brake', state['gaps'])

    def test_the_check_off_and_no_dry_run_are_gaps(self):
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        state = self.readiness()
        self.assertIn('check_off', state['gaps'])
        self.assertIn('no_dry_run', state['gaps'])
        self.assertFalse(state['enabled'])

    def test_the_product_map_and_the_history_readings_are_context_not_a_gap(self):
        from services.cpe_check_service import RESULTS
        from services.cpe_product_history import READINGS
        self.ready_setup()
        state = self.readiness()
        self.assertIsNone(state['product_map'])
        self.assertEqual(set(state['history']), set(READINGS) | {'not_computed'})
        self.assertEqual(state['history']['not_computed'], 1)      # the open result has no history yet
        self.assertEqual(sum(v for k, v in state['history'].items() if k != 'not_computed'), 0)
        self.assertEqual((state['state'], state['gaps']), ('ready', []))
        self.add_map(upload=1)
        with_map = self.readiness()
        self.assertEqual((with_map['state'], with_map['gaps']), ('ready', []))
        self.assertEqual({k: with_map['product_map'][k] for k in ('pairs', 'products', 'cves', 'sources')},
                         {'pairs': 3, 'products': 2, 'cves': 3, 'sources': {'feed': 2, 'upload': 1}})
        self.assertIsNotNone(with_map['product_map']['as_of'])
        self.assertEqual(with_map['results'], state['results'])
        self.assertEqual(set(RESULTS), set(with_map['results']))

    def test_the_history_readings_count_the_open_results_by_their_first_product(self):
        from tests.test_cpe_02_finding_card import CASES
        self.ready_setup()
        basis, base = CASES['refuted']
        for cve, readings in (('CVE-2026-60011', ['foreign_ecosystem', 'mixed']), ('CVE-2026-60012', ['foreign_ecosystem']),
                              ('CVE-2026-60013', ['history_unavailable']), ('CVE-2026-60014', 'not-a-list')):
            stored = [{'product': 'a:b', 'reading': r} for r in readings] if isinstance(readings, list) else readings
            self.finding(cve, evidence_=dict(base, history=stored))
        closed = self.finding('CVE-2026-60015', open_=False, evidence_=dict(base, history=[{'reading': 'mixed'}]))
        self.assertIsNotNone(closed)
        history = self.readiness()['history']
        self.assertEqual({k: v for k, v in history.items() if v},
                         {'foreign_ecosystem': 2, 'history_unavailable': 1, 'not_computed': 2})

    def test_results_blind_reasons_and_repositories(self):
        self.ready_setup()
        self.finding('CVE-2026-60003', result='blind')
        self.finding('CVE-2026-60004', result='likely_refuted')
        state = self.readiness()
        self.assertEqual(state['results']['refuted'], 1)
        self.assertEqual(state['results']['blind'], 1)
        self.assertEqual(state['blind_reasons'], {'nvd_unanalyzed': 1})
        self.assertEqual(state['repos'], {'checked': 2, 'package_repo': 1})


class CardTestCase(_ReadinessCase):

    def page(self, locale='en'):
        response = self.login('cpe8-admin', locale).get(PAGE)
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        card = re.search(r'<section[^>]*id="cpe-readiness".*?</section>', html, re.S)
        self.assertIsNotNone(card)
        return card.group(0)

    def test_the_card_draws_each_part(self):
        self.ready_setup()
        self.finding('CVE-2026-60005', human='agree_fp', human_by='cpe8-dev')
        card = self.page()
        self.assertIn('data-cpe-readiness="incomplete"', card)   # the second finding has no NVD record
        self.assertIn('NVD records: 2 CVEs in scope, 1 from NVD, 0 from Dependency-Check reports only, 1 without a '
                      'record.', card)
        self.assertIn('Last advisory download:', card)
        self.assertIn('data-cpe-route="maven:public"', card)
        self.assertIn('data-cpe-count="refuted"', card)
        self.assertIn('data-cpe-basis-row="fix_invariant"', card)
        self.assertIn('data-cpe-gate="not_met"', card)
        self.assertIn('fewer than 73 clean signatures', card)
        self.assertIn('data-cpe-brake="off"', card)
        self.assertIn('data-cpe-dry-run', card)
        self.assertIn('name="kind" value="measure"', card)

    def test_the_product_map_block_says_what_is_there_and_how_the_results_read_it(self):
        from tests.test_cpe_02_finding_card import CASES
        self.ready_setup()
        card = self.page()
        self.assertIn('data-cpe-product-map="none"', card)
        self.assertIn('Product map: none.', card)
        self.assertIn('data-cpe-readiness="ready"', card)          # the missing map is not a gap
        self.assertNotIn('data-cpe-gap="product_map"', card)
        basis, base = CASES['refuted']
        self.finding('CVE-2026-60021', evidence_=dict(base, history=[{'product': 'a:b', 'reading': 'foreign_ecosystem'}]))
        self.add_map(upload=1)
        card = self.page()
        self.assertIn('data-cpe-product-map="present"', card)
        self.assertIn('Product map: 3 product–CVE pairs for 2 products and 3 CVEs, as of ', card)
        self.assertIn('2 from the intel feed, 1 from uploads.', card)
        self.assertIn('data-cpe-history-count="foreign_ecosystem"', card)
        self.assertIn('Other ecosystems only', card)
        self.assertIn('data-cpe-history-count="not_computed"', card)
        self.assertNotIn('data-cpe-history-count="mixed"', card)

    def test_the_product_map_block_renders_in_turkish(self):
        self.ready_setup()
        self.add_map()
        card = self.page('tr')
        self.assertIn('data-cpe-product-map="present"', card)
        self.assertNotIn('Product map:', card)
        self.assertNotIn('Product history of the open results', card)

    def test_blind_says_fix_invariant_cannot_see(self):
        self.ready_setup()
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'false')
        card = self.page()
        self.assertIn('data-cpe-readiness="blind"', card)
        self.assertIn('fix_invariant is blind: neither side of a fix boundary can be read.', card)

    def test_the_card_renders_in_turkish(self):
        self.ready_setup()
        card = self.page('tr')
        self.assertNotIn('CPE check readiness', card)
        self.assertNotIn('Labels and precision', card)

    def test_compute_now_is_admin_only_and_claimed_once_per_window(self):
        from unittest import mock
        from services import cpe_check_service as ccs
        with mock.patch.object(ccs, 'trigger_run') as trigger:
            refused = self.login('cpe8-dev').post('/config/advisory/cpe-check/run', data={'kind': 'dry_run'})
            self.assertEqual(refused.status_code, 302)
            trigger.assert_not_called()
            client = self.login('cpe8-admin')
            client.post('/config/advisory/cpe-check/run', data={'kind': 'dry_run'})
            client.post('/config/advisory/cpe-check/run', data={'kind': 'dry_run'})
            client.post('/config/advisory/cpe-check/run', data={'kind': 'measure'})
            client.post('/config/advisory/cpe-check/run', data={'kind': 'everything'})
        self.assertEqual([call.args[1] for call in trigger.call_args_list], ['dry_run', 'measure'])

    def test_the_background_run_stores_a_row(self):
        from services import cpe_check_service as ccs
        self.finding('CVE-2026-60006')
        ccs.trigger_run(self.app, 'dry_run').join(timeout=60)
        self.db.session.expire_all()
        self.assertIsNotNone(ccs.latest_dry_run_summary(self.db.session))


if __name__ == '__main__':
    unittest.main()
