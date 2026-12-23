"""CPE-02-F4 part 2 — the product history signal: the pure summary, the Gatherer, the stored evidence.

Plan: internal plan CPE-02, §2, §3 and "Üç kanarya nasıl okunur".

- `summarize` gives each of the seven readings from synthetic rows, leaves this CVE out, leaves hubs and Rejected CVEs
  out (counting the hubs), lets a CNA ecosystem turn `foreign_ecosystem` into `mixed`, bounds its lists, keeps the
  package as the advisory writes it, and compares no name with a CPE name.
- The three canaries keep their results and read as the plan says: 175727 `foreign_ecosystem`, 211345
  `unreviewed_history`, 236207 `own_ecosystem`; with no map every finding reads `history_unavailable`.
- The history is stored in `cpe_evidence['history']`; a change of the map refreshes it through the fingerprint, an
  unchanged one writes nothing.
"""
import json
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import cpe_check_service as ccs  # noqa: E402
from services import cpe_product_history as hist  # noqa: E402
from tests.test_cpe_02_evaluator import REST, CpeCase  # noqa: E402

AS_OF = datetime(2026, 9, 1)


def mrow(cve, *, count=1, status='Analyzed', cna=None, as_of=AS_OF, source='feed:5'):
    return hist.MapRow(cve, status, count, cna, as_of, source)


def adv(cve, ecosystem, package, source='osv'):
    return (cve, ecosystem, package, source)


def others(n, **kwargs):
    return [mrow(f'CVE-2020-{i:05d}', **kwargs) for i in range(1, n + 1)]


def go_minio(n):
    return [adv(f'CVE-2020-{i:05d}', 'go', 'github.com/minio/minio') for i in range(1, n + 1)]


def summary(rows, advisories, *, product='minio:minio', cve='CVE-2021-21390', ecosystem='pypi', package='minio'):
    return hist.summarize(product, cve, ecosystem, package, rows, advisories)


class ReadingsTestCase(unittest.TestCase):

    def test_the_constants_follow_the_plan_and_d4(self):
        self.assertEqual((hist.HISTORY_MIN_CVES, hist.HISTORY_MAX_ECOSYSTEMS, hist.HISTORY_MAX_PACKAGES,
                          hist.HISTORY_AI_MAX_CHARS), (3, 4, 3, 400))
        self.assertEqual(hist.HISTORY_MAX_PRODUCTS_PER_CVE, ccs.D4_MAX_PRODUCTS_PER_SIBLING)
        self.assertEqual(len(hist.READINGS), 7)

    def test_no_map_is_history_unavailable(self):
        self.assertEqual(summary(None, []), {'product': 'minio:minio', 'reading': 'history_unavailable'})

    def test_no_other_cve_is_no_history(self):
        self.assertEqual(summary([], [])['reading'], 'no_history')
        only_this = summary([mrow('CVE-2021-21390')], go_minio(3))
        self.assertEqual((only_this['reading'], only_this['other_cves']), ('no_history', 0))

    def test_hubs_and_rejected_cves_are_not_history(self):
        rows = [mrow('CVE-2020-00001', count=hist.HISTORY_MAX_PRODUCTS_PER_CVE + 1),
                mrow('CVE-2020-00002', count=40), mrow('CVE-2020-00003', status='Rejected')]
        got = summary(rows, [adv(r.cve, 'go', 'github.com/minio/minio') for r in rows])
        self.assertEqual((got['reading'], got['other_cves'], got['hub_excluded']), ('no_history', 0, 2))
        edge = summary([mrow('CVE-2020-00001', count=hist.HISTORY_MAX_PRODUCTS_PER_CVE)], [])
        self.assertEqual((edge['other_cves'], edge['hub_excluded']), (1, 0), 'the limit itself is not a hub')

    def test_cves_without_a_naming_advisory_are_unreviewed_history(self):
        got = summary(others(4), [adv('CVE-2020-00001', 'go', '')])
        self.assertEqual((got['reading'], got['other_cves'], got['with_advisory']), ('unreviewed_history', 4, 0))

    def test_fewer_than_three_cves_with_an_advisory_is_too_few(self):
        got = summary(others(5), go_minio(2))
        self.assertEqual((got['reading'], got['with_advisory']), ('too_few', 2))
        self.assertEqual(summary(others(5), go_minio(3))['reading'], 'foreign_ecosystem')

    def test_a_product_whose_advisories_are_all_another_ecosystem_is_foreign(self):
        """175727: PyPI minio bound to minio:minio, whose other CVEs name the Go module."""
        got = summary(others(5), go_minio(4))
        self.assertEqual(got['reading'], 'foreign_ecosystem')
        self.assertEqual((got['other_cves'], got['with_advisory'], got['own_ecosystem_cves'], got['own_package_cves']),
                         (5, 4, 0, 0))
        self.assertEqual(got['ecosystems'], [{'ecosystem': 'go', 'cves': 4, 'packages': ['github.com/minio/minio']}])
        self.assertEqual((got['as_of'], got['map_source'], got['cna_ecosystems']), ('2026-09-01', 'feed', {}))

    def test_the_cna_naming_the_findings_ecosystem_makes_it_mixed(self):
        rows = others(5)
        rows[0] = mrow('CVE-2020-00001', cna=['pypi'])
        got = summary(rows, go_minio(4))
        self.assertEqual((got['reading'], got['cna_ecosystems']), ('mixed', {'pypi': 1}))
        elsewhere = [mrow(r.cve, cna=['maven']) for r in rows]
        self.assertEqual(summary(elsewhere, go_minio(4))['reading'], 'foreign_ecosystem',
                         'a CNA ecosystem that is not the finding\'s changes nothing')

    def test_advisories_in_the_findings_ecosystem_only_are_own_ecosystem(self):
        """236207: the server artifact in most CVEs, the client in one."""
        rows = others(4)
        advisories = [adv('CVE-2020-00001', 'maven', 'org.elasticsearch:elasticsearch'),
                      adv('CVE-2020-00002', 'Maven', 'org.elasticsearch:elasticsearch'),
                      adv('CVE-2020-00003', 'maven', 'org.elasticsearch:elasticsearch', 'github_advisory'),
                      adv('CVE-2020-00004', 'maven', REST)]
        got = summary(rows, advisories, product='elastic:elasticsearch', cve='CVE-2026-94398', ecosystem='maven',
                      package=REST)
        self.assertEqual((got['reading'], got['own_ecosystem_cves'], got['own_package_cves']), ('own_ecosystem', 4, 1))
        self.assertEqual(got['ecosystems'], [{'ecosystem': 'maven', 'cves': 4,
                                              'packages': ['org.elasticsearch:elasticsearch', REST]}])

    def test_several_ecosystems_are_mixed_and_say_nothing(self):
        advisories = go_minio(3) + [adv('CVE-2020-00004', 'PyPI', 'minio'), adv('CVE-2020-00005', 'pypi', 'minio')]
        got = summary(others(5), advisories)
        self.assertEqual((got['reading'], got['own_ecosystem_cves'], got['own_package_cves']), ('mixed', 2, 2))

    def test_the_readings_are_in_the_code_list_and_the_summary_is_json(self):
        for rows, advisories in ((None, []), ([], []), (others(4), []), (others(4), go_minio(2)), (others(5), go_minio(4))):
            got = summary(rows, advisories)
            self.assertIn(got['reading'], hist.READINGS)
            self.assertEqual(json.loads(json.dumps(got)), got)


class ScopeAndBoundsTestCase(unittest.TestCase):

    def test_this_cve_is_left_out_of_the_map_and_of_the_advisories(self):
        rows = others(3) + [mrow('CVE-2021-21390')]
        with_this = summary(rows, go_minio(3) + [adv('CVE-2021-21390', 'pypi', 'minio')])
        self.assertEqual((with_this['reading'], with_this['own_ecosystem_cves'], with_this['other_cves']),
                         ('foreign_ecosystem', 0, 3))
        lower = summary(rows, go_minio(3), cve='cve-2021-21390')
        self.assertEqual(lower['other_cves'], 3, 'the id is compared canonically')

    def test_advisories_of_cves_the_map_does_not_hold_are_ignored(self):
        got = summary(others(3), go_minio(3) + [adv('CVE-2019-99999', 'pypi', 'minio')])
        self.assertEqual((got['reading'], got['with_advisory']), ('foreign_ecosystem', 3))

    def test_a_hubs_advisories_are_not_read(self):
        rows = others(3) + [mrow('CVE-2020-00009', count=9)]
        got = summary(rows, go_minio(3) + [adv('CVE-2020-00009', 'pypi', 'minio')])
        self.assertEqual((got['reading'], got['hub_excluded'], got['other_cves']), ('foreign_ecosystem', 1, 3))

    def test_lists_are_bounded_and_ordered_by_how_often_they_are_named(self):
        advisories = []
        ecosystems = ('go', 'npm', 'pypi', 'maven', 'nuget', 'rust')
        for i in range(1, 13):
            advisories.append(adv(f'CVE-2020-{i:05d}', ecosystems[i % 6], f'pkg-{i % 5}-{i % 6}'))
        for i in range(1, 4):
            advisories.append(adv(f'CVE-2020-{i:05d}', 'go', f'extra{i}'))
        got = summary(others(12), advisories, package='unrelated', ecosystem='cargo')
        self.assertEqual(len(got['ecosystems']), hist.HISTORY_MAX_ECOSYSTEMS)
        self.assertTrue(all(len(e['packages']) <= hist.HISTORY_MAX_PACKAGES for e in got['ecosystems']))
        counts = [e['cves'] for e in got['ecosystems']]
        self.assertEqual(counts, sorted(counts, reverse=True))
        self.assertEqual(got['ecosystems'][0]['ecosystem'], 'go')
        self.assertEqual(len(got['ecosystems'][0]['packages']), hist.HISTORY_MAX_PACKAGES)

    def test_a_package_is_shown_as_the_advisory_writes_it_and_counted_by_its_normal_form(self):
        advisories = [adv('CVE-2020-00001', 'PyPI', 'Mini_O'), adv('CVE-2020-00002', 'pypi', 'mini-o'),
                      adv('CVE-2020-00003', 'pypi', 'mini.o')]
        got = summary(others(3), advisories, package='mini_o')
        self.assertEqual((got['reading'], got['own_package_cves']), ('own_ecosystem', 3))
        self.assertEqual(got['ecosystems'], [{'ecosystem': 'pypi', 'cves': 3, 'packages': ['Mini_O']}])

    def test_no_name_is_compared_with_a_cpe_name(self):
        """The product `minio:minio` equal to the package `minio` reads like `acme:widget` for the same rows."""
        same_name = summary(others(4), go_minio(4), product='minio:minio', package='minio')
        other_name = summary(others(4), go_minio(4), product='acme:widget', package='minio')
        self.assertEqual({k: v for k, v in same_name.items() if k != 'product'},
                         {k: v for k, v in other_name.items() if k != 'product'})

    def test_the_date_and_the_source_of_the_map(self):
        rows = [mrow('CVE-2020-00001', as_of=datetime(2026, 8, 1), source='upload'),
                mrow('CVE-2020-00002', as_of=datetime(2026, 9, 3), source='feed:9'),
                mrow('CVE-2020-00003', source='feed:9'), mrow('CVE-2021-21390', as_of=datetime(2030, 1, 1))]
        got = summary(rows, go_minio(3))
        self.assertEqual((got['as_of'], got['map_source']), ('2026-09-03', 'mixed'))
        self.assertEqual(summary(rows[:1], [])['map_source'], 'upload')


class _HistoryCase(CpeCase):

    def map_rows(self, product, cves, *, count=1, cna=None, source='feed:5', status='Analyzed'):
        from models.native import NativeNvdProductCve
        self.db.session.add_all(NativeNvdProductCve(
            product=product, cve=cve, vuln_status=status, last_modified_at=AS_OF, app_product_count=count,
            cna_ecosystems=cna, source=source, as_of=AS_OF) for cve in cves)
        self.db.session.commit()

    def advisories(self, cves, ecosystem, package, source='osv'):
        from models.native import NativeAdvisoryIntel
        self.db.session.add_all(NativeAdvisoryIntel(advisory_id=f'GHSA-{i:04d}-{cve[-5:]}', cve=cve, ecosystem=ecosystem,
                                                    package_name=package, source=source)
                                for i, cve in enumerate(cves))
        self.db.session.commit()

    def history_of(self, finding):
        return self.verdict(finding).cpe_evidence.get('history')


def _cves(n, start=1):
    return [f'CVE-2020-{i:05d}' for i in range(start, start + n)]


class CanaryHistoryTestCase(_HistoryCase):

    def test_175727_reads_foreign_ecosystem_and_stays_likely_refuted(self):
        finding = self.minio()
        self.map_rows('minio:minio', _cves(4) + ['CVE-2021-21390'])
        self.advisories(_cves(4), 'go', 'github.com/minio/minio')
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual(row.cpe_result, 'likely_refuted', row.cpe_evidence)
        [history] = row.cpe_evidence['history']
        self.assertEqual((history['product'], history['reading'], history['other_cves'], history['with_advisory']),
                         ('minio:minio', 'foreign_ecosystem', 4, 4))
        self.assertEqual(history['ecosystems'], [{'ecosystem': 'go', 'cves': 4, 'packages': ['github.com/minio/minio']}])

    def test_211345_reads_unreviewed_history_or_no_history(self):
        finding = self.libfb303()
        self.map_rows('facebook:thrift', _cves(3))
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual(row.cpe_result, 'likely_refuted')
        self.assertEqual(self.history_of(finding)[0]['reading'], 'unreviewed_history')
        from models.native import NativeNvdProductCve
        self.db.session.query(NativeNvdProductCve).delete()
        self.map_rows('other:product', _cves(2))
        self.check(finding)
        self.assertEqual(self.history_of(finding)[0]['reading'], 'no_history')
        self.assertEqual(self.verdict(finding).cpe_result, 'likely_refuted')

    def test_236207_reads_own_ecosystem_and_stays_refuted(self):
        finding = self.rest_client()
        self.map_rows('elastic:elasticsearch', _cves(4))
        self.advisories(_cves(3), 'maven', 'org.elasticsearch:elasticsearch')
        self.advisories(_cves(1, start=4), 'maven', REST)
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['fix_invariant']), row.cpe_evidence)
        [history] = row.cpe_evidence['history']
        self.assertEqual((history['reading'], history['own_ecosystem_cves'], history['own_package_cves']),
                         ('own_ecosystem', 4, 1))
        self.assertGreater(history['ecosystems'][0]['cves'], 0)
        self.assertEqual(row.cpe_evidence['d4'], {'tied_here': [], 'elsewhere': []},
                         'the history is not D4: it adds no sibling to the decision')

    def test_with_no_map_every_finding_reads_history_unavailable(self):
        findings = [self.rest_client(), self.libfb303(), self.minio()]
        self.check(*findings)
        for finding in findings:
            with self.subTest(finding.component_name):
                self.assertEqual(self.history_of(finding), [{'product': self.verdict(finding).cpe_evidence[
                    'checked_products'][0], 'reading': 'history_unavailable'}])

    def test_a_changed_map_refreshes_the_stored_history_through_the_fingerprint(self):
        finding = self.minio()
        first = self.check(finding)
        self.assertEqual(first['written'], 1)
        before = self.verdict(finding).cpe_inputs_fingerprint
        self.assertEqual(self.history_of(finding)[0]['reading'], 'history_unavailable')
        self.map_rows('minio:minio', _cves(4))
        self.advisories(_cves(4), 'go', 'github.com/minio/minio')
        second = self.check(finding)
        self.assertEqual((second['written'], second['unchanged']), (1, 0))
        self.assertNotEqual(self.verdict(finding).cpe_inputs_fingerprint, before)
        self.assertEqual(self.history_of(finding)[0]['reading'], 'foreign_ecosystem')
        third = self.check(finding)
        self.assertEqual((third['written'], third['unchanged']), (0, 1), 'nothing moved: nothing is written')
        self.advisories(_cves(1, start=5), 'pypi', 'minio')
        self.map_rows('minio:minio', _cves(1, start=5))
        fourth = self.check(finding)
        self.assertEqual(fourth['written'], 1)
        self.assertEqual(self.history_of(finding)[0]['reading'], 'mixed')

    def test_a_map_row_of_another_product_does_not_move_the_fingerprint(self):
        finding = self.minio()
        self.map_rows('minio:minio', _cves(4))
        self.check(finding)
        before = self.verdict(finding).cpe_inputs_fingerprint
        self.map_rows('someone:else', _cves(3, start=50))
        stats = self.check(finding)
        self.assertEqual((stats['written'], stats['unchanged']), (0, 1))
        self.assertEqual(self.verdict(finding).cpe_inputs_fingerprint, before)

    def test_a_finding_outside_the_check_gets_no_history(self):
        finding = self.minio()
        self.map_rows('minio:minio', _cves(4))
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).update(
            {'verdict': 'mismatch'})
        self.db.session.commit()
        self.check(finding)
        self.assertIsNone(self.verdict(finding).cpe_evidence)


if __name__ == '__main__':
    unittest.main()
