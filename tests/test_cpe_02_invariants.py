"""CPE-02 part 7 — what the CPE check never does (plan, "Hiçbir zaman", and the Parça 7 invariants).

- A name is never evidence: renaming the CPE product, even to the package's own name, leaves the result alone.
- It writes no `n_advisory_intel` row and no column the name verdict, ADV-13, `machine_verified` or the AI gate read.
- Absence is never "not affected": without stored releases nothing is refuted.
- Evaluating makes no request: with every `requests` call failing, the run completes, B2 included, and writes no
  content index row.
- Observe only: no finding's state changes.
- CPE-02-F4: the product history is context. The result, the basis and every signal list are byte for byte the same
  with and without it, whatever it reads, and nothing that decides or closes reads it.
"""
import inspect
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import requests  # noqa: E402

from services import cpe_check_service as ccs  # noqa: E402
from services import nvd_cve_service as nvd  # noqa: E402
from tests.test_cpe_02_evaluator import CpeCase  # noqa: E402

ADV_COLUMNS = ('ecosystem', 'package_name', 'cve', 'verdict', 'advisory_ids', 'advisory_packages',
               'relocated_to_finding_ids', 'named_package_status', 'advisory_data_as_of', 'computed_at',
               'human_action', 'human_action_by_id', 'human_action_at', 'human_action_notes', 'content_result',
               'content_evidence', 'content_checked_at', 'content_advisory_as_of', 'content_advisory_fingerprint',
               'auto_action', 'auto_action_at', 'auto_action_detail')
STATE_COLUMNS = ('active', 'verified', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted', 'mitigated',
                 'is_mitigated', 'severity', 'risk_level', 'last_status_update')


class NamesTestCase(CpeCase):

    def test_renaming_the_cpe_product_changes_nothing(self):
        results = {}
        for criteria in ('cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*',
                         'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*',
                         'cpe:2.3:a:elasticsearch:elasticsearch-rest-client:*:*:*:*:*:*:*:*'):
            with self.subTest(criteria):
                self.setUp()
                finding = self.rest_client(criteria=criteria)
                self.check(finding)
                row = self.verdict(finding)
                results[criteria] = (row.cpe_result, tuple(row.cpe_basis))
        self.assertEqual(len(set(results.values())), 1, results)
        self.assertEqual(next(iter(results.values())), ('refuted', ('fix_invariant',)))

    def test_a_product_named_like_the_package_is_not_a_match(self):
        """libfb303's group is org.apache.thrift; a CPE product apache:thrift reads "the same" by name. The structural
        layer does not read names: the result is the same as for facebook:thrift."""
        results = []
        for product in ('facebook:thrift', 'apache:thrift', 'apache:libfb303'):
            with self.subTest(product):
                self.setUp()
                finding = self.libfb303(product=product)
                self.check(finding)
                results.append(self.verdict(finding).cpe_result)
        self.assertEqual(results, ['likely_refuted'] * 3)


class WritesTestCase(CpeCase):

    def _snapshot(self, findings):
        from sqlalchemy import func
        from models.native import NativeAdvisoryIntel, NativeFinding, NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        verdicts = {v.finding_id: tuple(getattr(v, c) for c in ADV_COLUMNS)
                    for v in self.db.session.query(NativeFindingAdvisoryVerdict).filter(
                        NativeFindingAdvisoryVerdict.finding_id.in_([f.id for f in findings]))}
        states = {f.id: tuple(getattr(f, c, None) for c in STATE_COLUMNS)
                  for f in self.db.session.query(NativeFinding).filter(NativeFinding.id.in_([f.id for f in findings]))}
        intel = self.db.session.query(func.count(NativeAdvisoryIntel.id)).scalar()
        return verdicts, states, intel

    def test_only_cpe_columns_are_written_and_no_finding_changes_state(self):
        from models.native import NativeFindingLifecycleEvent
        findings = [self.rest_client(), self.libfb303(), self.minio()]
        before = self._snapshot(findings)
        events = self.db.session.query(NativeFindingLifecycleEvent).count()
        stats = self.check(*findings)
        self.assertEqual(stats['written'], 3)
        self.assertEqual(self._snapshot(findings), before)
        self.assertEqual(self.db.session.query(NativeFindingLifecycleEvent).count(), events)


class AbsenceTestCase(CpeCase):

    def test_without_stored_releases_nothing_is_refuted(self):
        finding = self.rest_client(releases=False)
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotIn(row.cpe_result, ('refuted', 'likely_refuted'))
        self.assertIn('d2_versions_unknown', row.cpe_basis)

    def test_without_the_findings_own_release_there_is_no_structural_result(self):
        from models.native import NativeArtifactReleaseDigest
        finding = self.libfb303()
        self.db.session.query(NativeArtifactReleaseDigest).filter_by(version='0.9.3').delete()
        self.db.session.commit()
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotIn(row.cpe_result, ('refuted', 'likely_refuted'))
        self.assertEqual((row.cpe_evidence['payload'], row.cpe_evidence['payload_clean']), (None, None),
                         'no file list, no payload guard: the structural layer cannot hold')


class NoRequestTestCase(CpeCase):

    def test_evaluation_makes_no_request_b2_included(self):
        from models.native import NativeArtifactContentIndex
        finding = self.rest_client()
        # The CNA names the server package: B2 compares this jar with it from the stored content index only.
        row = nvd.reduce_nvd_record({'id': 'CVE-2026-94398', 'vulnStatus': 'Analyzed',
                                     'lastModified': '2026-07-01T10:00:00.000', 'configurations': [{'nodes': [{
                                         'operator': 'OR', 'negate': False, 'cpeMatch': [{
                                             'vulnerable': True, 'versionStartIncluding': '8.12.0',
                                             'versionEndExcluding': '8.19.22',
                                             'criteria': 'cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*'}]}]}]})
        row['cna_packages'] = [{'collectionURL': 'https://repo1.maven.org/maven2',
                                'packageName': 'org.elasticsearch:elasticsearch'}]
        self.nvd_row(row=row)
        failing = mock.Mock(side_effect=AssertionError('no request while evaluating'))
        with mock.patch.object(requests, 'get', failing), mock.patch.object(requests, 'head', failing), \
                mock.patch.object(requests, 'Session', failing), mock.patch.object(requests, 'request', failing):
            stats = self.check(finding)
        self.assertEqual((stats['failed'], stats['evaluated']), (0, 1))
        failing.assert_not_called()
        self.assertEqual(self.db.session.query(NativeArtifactContentIndex).count(), 0)
        b2 = self.verdict(finding).cpe_evidence['b2']
        self.assertEqual(b2['outcomes'], {'org.elasticsearch:elasticsearch': 'unavailable'})
        self.assertFalse(b2['absent'], 'an artifact that could not be read is no evidence')


SIGNALS = ('supporting', 'corroborating', 'refuting', 'shown', 'missing')


def _history(reading):
    return [{'product': 'minio:minio', 'reading': reading, 'other_cves': 5, 'hub_excluded': 1, 'with_advisory': 4,
             'ecosystems': [{'ecosystem': 'go', 'cves': 4, 'packages': ['github.com/minio/minio']}],
             'own_ecosystem_cves': 0, 'own_package_cves': 0, 'cna_ecosystems': {}, 'as_of': '2026-09-01',
             'map_source': 'feed'}]


def _bytes(value):
    return json.dumps(value, sort_keys=True, default=str)


class HistoryIsContextTestCase(CpeCase):
    """K1 = (a): the history is display and AI evidence only."""

    def _facts(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        from services import cpe_artifact_service as cas
        self.db.session.expire_all()
        verdict = self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).one()
        gatherer = ccs.Gatherer(self.db.session, cas.ReleaseStore(self.db.session, None, fetch=False))
        facts = gatherer.facts(finding, verdict)
        facts.pop('history', None)
        return facts

    def test_no_reading_changes_the_result_the_basis_or_a_signal_list(self):
        from services import cpe_product_history as history
        for build in (self.rest_client, self.libfb303, self.minio):
            with self.subTest(build.__name__):
                self.setUp()
                facts = self._facts(build())
                plain = ccs.decide(facts)
                self.assertNotIn('history', plain['evidence'])
                self.assertEqual(_bytes(ccs.decide({**facts, 'history': None})), _bytes(plain),
                                 'a history of None is no history')
                self.assertEqual(_bytes(ccs.decide({**facts, 'history': []})), _bytes(plain))
                for reading in history.READINGS:
                    got = ccs.decide({**facts, 'history': _history(reading)})
                    self.assertEqual((got['result'], got['basis']), (plain['result'], plain['basis']), reading)
                    for name in SIGNALS:
                        self.assertEqual(_bytes(got['evidence'][name]), _bytes(plain['evidence'][name]), (reading, name))
                    rest = {k: v for k, v in got['evidence'].items() if k != 'history'}
                    self.assertEqual(_bytes(rest), _bytes(plain['evidence']), reading)
                    self.assertEqual(got['evidence']['history'], _history(reading))

    def test_the_stored_row_is_the_same_with_and_without_a_map_but_for_the_history(self):
        from models.native import NativeAdvisoryIntel, NativeNvdProductCve
        from datetime import datetime
        stored = {}
        for with_map in (False, True):
            self.setUp()
            finding = self.minio()
            if with_map:
                cves = [f'CVE-2020-{i:05d}' for i in range(1, 6)]
                self.db.session.add_all(NativeNvdProductCve(
                    product='minio:minio', cve=cve, vuln_status='Analyzed', last_modified_at=datetime(2026, 9, 1),
                    app_product_count=1, cna_ecosystems=None, source='feed:5', as_of=datetime(2026, 9, 1))
                    for cve in cves)
                self.db.session.add_all(NativeAdvisoryIntel(
                    advisory_id=f'GHSA-0000-{cve[-5:]}', cve=cve, ecosystem='go', package_name='github.com/minio/minio',
                    source='osv') for cve in cves)
                self.db.session.commit()
            self.check(finding)
            row = self.verdict(finding)
            stored[with_map] = (row.cpe_result, list(row.cpe_basis), dict(row.cpe_evidence))
        (result0, basis0, ev0), (result1, basis1, ev1) = stored[False], stored[True]
        self.assertEqual((result0, basis0), (result1, basis1))
        self.assertEqual(ev0['history'][0]['reading'], 'history_unavailable')
        self.assertEqual(ev1['history'][0]['reading'], 'foreign_ecosystem')
        self.assertEqual(_bytes({k: v for k, v in ev0.items() if k != 'history'}),
                         _bytes({k: v for k, v in ev1.items() if k != 'history'}))

    def test_the_history_is_part_of_what_the_fingerprint_covers(self):
        facts = self._facts(self.minio())
        self.assertNotEqual(ccs.fingerprint(facts), ccs.fingerprint({**facts, 'history': _history('mixed')}))
        self.assertNotEqual(ccs.fingerprint({**facts, 'history': _history('mixed')}),
                            ccs.fingerprint({**facts, 'history': _history('foreign_ecosystem')}))

    def test_evaluating_with_a_history_makes_no_request(self):
        from datetime import datetime
        from models.native import NativeAdvisoryIntel, NativeNvdProductCve
        finding = self.minio()
        cves = [f'CVE-2020-{i:05d}' for i in range(1, 5)]
        self.db.session.add_all(NativeNvdProductCve(
            product='minio:minio', cve=cve, vuln_status='Analyzed', last_modified_at=None, app_product_count=1,
            cna_ecosystems=['pypi'], source='upload', as_of=datetime(2026, 9, 1)) for cve in cves)
        self.db.session.add_all(NativeAdvisoryIntel(
            advisory_id=f'GHSA-0001-{cve[-5:]}', cve=cve, ecosystem='go', package_name='x', source='osv')
            for cve in cves)
        self.db.session.commit()
        failing = mock.Mock(side_effect=AssertionError('no request while evaluating'))
        with mock.patch.object(requests, 'get', failing), mock.patch.object(requests, 'head', failing), \
                mock.patch.object(requests, 'Session', failing), mock.patch.object(requests, 'request', failing):
            stats = self.check(finding)
        self.assertEqual((stats['failed'], stats['evaluated']), (0, 1))
        failing.assert_not_called()
        self.assertEqual(self.verdict(finding).cpe_evidence['history'][0]['reading'], 'mixed')

    def test_nothing_that_decides_or_closes_reads_the_history(self):
        for function in (ccs.decide, ccs._blind_reason, ccs._unknown_reasons, ccs.dismissal_blocker,
                         ccs._risk_untracked, ccs.misattribution_candidates, ccs.same_jar_set, ccs.suggests_fp,
                         ccs.Gatherer._supporting, ccs.Gatherer._b2, ccs.Gatherer._control, ccs.D4Index.for_finding):
            with self.subTest(function.__qualname__):
                source = inspect.getsource(function)
                self.assertNotIn('history', source)
                self.assertNotIn('NvdProductCve', source)
        self.assertNotIn('cpe_product_history', inspect.getsource(ccs.D4Index))

    def test_the_history_is_not_a_signal_group_and_has_no_reason_code(self):
        from services import cpe_product_history as history
        facts = self._facts(self.minio())
        evidence = ccs.decide({**facts, 'history': _history('foreign_ecosystem')})['evidence']
        for name in SIGNALS:
            self.assertNotIn('foreign_ecosystem', evidence[name])
        self.assertTrue(all(reading not in ccs.RESULTS for reading in history.READINGS))


if __name__ == '__main__':
    unittest.main()
