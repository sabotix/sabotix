"""ADV-17 — an advisory verdict for findings that carry only a GitHub advisory id (no CVE).

Plan: internal plan ADV-17. The judge looks such a finding up by its GHSA id
(`NativeFinding.advisory_id`, ADV-12) instead of returning `insufficient_identity`; the finding's own `cve` stays the
scanner's. Closing on such a verdict (ADV-13) is on (user decision 2026-10-03), behind the named allow-list
`AUTO_DISMISS_IDENTITY_KINDS` so it can be narrowed again in one place.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs  # noqa: E402
from services import advisory_verdict_service as avs  # noqa: E402

GHSA_A = 'GHSA-jr5f-v2jv-69x6'
GHSA_B = 'GHSA-4hjh-wcwx-xvwj'
GHSA_C = 'GHSA-7fh5-64p2-3v2j'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class LookupKeyTestCase(unittest.TestCase):
    """Pure: what a finding is judged by."""

    def test_the_scanner_cve_wins_whenever_it_is_there(self):
        finding = SimpleNamespace(cve=' cve-2026-1234 ', advisory_id=GHSA_A)
        self.assertEqual(avs.verdict_lookup_key(finding), ('CVE-2026-1234', avs.IDENTITY_CVE))

    def test_a_blank_cve_falls_back_to_the_advisory_id(self):
        for blank in (None, '', '   '):
            with self.subTest(cve=blank):
                finding = SimpleNamespace(cve=blank, advisory_id=GHSA_A)
                self.assertEqual(avs.verdict_lookup_key(finding), (GHSA_A, avs.IDENTITY_ADVISORY_ID))

    def test_a_resolved_cve_is_the_key_as_in_the_ai_evidence(self):
        # ADV-12's resolved CVE is read first, the GHSA only when the advisory resolves to no single CVE.
        finding = SimpleNamespace(cve='', advisory_id=GHSA_A, resolved_cve='CVE-2026-1')
        self.assertEqual(avs.verdict_lookup_key(finding), ('CVE-2026-1', avs.IDENTITY_ADVISORY_ID))

    def test_one_key_rule_for_both_paths(self):
        from services.advisory_identity import advisory_lookup_key, finding_advisory_lookup_key
        self.assertEqual(advisory_lookup_key(' cve-2026-1 ', GHSA_A), 'CVE-2026-1')
        self.assertEqual(advisory_lookup_key(None, GHSA_A.upper()), GHSA_A)
        self.assertIsNone(advisory_lookup_key('  ', 'not-a-ghsa'))
        self.assertEqual(finding_advisory_lookup_key(SimpleNamespace(cve=' ', advisory_id=GHSA_A,
                                                                     resolved_cve='CVE-2026-2')), 'CVE-2026-2')

    def test_the_advisory_id_is_normalized_as_the_table_stores_it(self):
        finding = SimpleNamespace(cve=None, advisory_id=GHSA_A.upper())
        self.assertEqual(avs.verdict_lookup_key(finding), (GHSA_A, avs.IDENTITY_ADVISORY_ID))

    def test_nothing_to_judge_by(self):
        for advisory_id in (None, '', 'PYSEC-2024-1', 'GHSA-../..'):
            with self.subTest(advisory_id=advisory_id):
                self.assertEqual(avs.verdict_lookup_key(SimpleNamespace(cve=None, advisory_id=advisory_id)),
                                 (None, None))

    def test_a_finding_without_the_adv12_columns_is_judged_as_before(self):
        self.assertEqual(avs.verdict_lookup_key(SimpleNamespace(cve=None)), (None, None))

    def test_identity_kind_of_a_verdict(self):
        self.assertEqual(avs.verdict_identity_kind({'cve': 'CVE-2026-1'}), avs.IDENTITY_CVE)
        self.assertEqual(avs.verdict_identity_kind({'cve': None}), avs.IDENTITY_ADVISORY_ID)
        self.assertEqual(avs.verdict_identity_kind(SimpleNamespace(cve='')), avs.IDENTITY_ADVISORY_ID)
        self.assertEqual(avs.verdict_identity_kind(SimpleNamespace(cve='CVE-2026-1')), avs.IDENTITY_CVE)

    def test_identity_keys(self):
        sibling = {'cve': '', 'advisory_id': GHSA_A, 'resolved_cve': 'CVE-2026-1'}
        self.assertEqual(avs.finding_identity_keys(sibling, avs.IDENTITY_ADVISORY_ID),
                         {GHSA_A.upper(), 'CVE-2026-1'})
        # A scanner CVE is the sibling's identity; resolved_cve only stands in for a blank one.
        scanner = {'cve': 'CVE-2026-2', 'advisory_id': None, 'resolved_cve': 'CVE-2026-9'}
        self.assertEqual(avs.finding_identity_keys(scanner, avs.IDENTITY_ADVISORY_ID), {'CVE-2026-2'})
        # The CVE rule (ADV-09) is untouched: only the scanner's CVE.
        self.assertEqual(avs.finding_identity_keys(sibling, avs.IDENTITY_CVE), set())
        self.assertEqual(avs.finding_identity_keys(scanner, avs.IDENTITY_CVE), {'CVE-2026-2'})

    def test_auto_dismiss_allows_both_identity_kinds(self):
        # User decision, 2026-10-03: GHSA-only verdicts close like CVE verdicts.
        self.assertEqual(acs.AUTO_DISMISS_IDENTITY_KINDS,
                         frozenset({avs.IDENTITY_CVE, avs.IDENTITY_ADVISORY_ID}))


class _DbCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.db = db
        product = NativeProduct(name=f'adv17-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv17-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        self.project_id = project.id
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'dc-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(title='SCA Scan', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(self.test)
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()

    def _finding(self, name, *, cve=None, advisory_id=GHSA_A, resolved_cve=None, version='1.0.0',
                 ecosystem='npm', risk_level='needs_action'):
        from models.native import NativeFinding
        f = NativeFinding(title=f'{name}:{version} - {advisory_id or cve}', severity='High', active=True,
                          false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                          component_name=name, component_version=version, cve=cve, advisory_id=advisory_id,
                          resolved_cve=resolved_cve, test_id=self.test.id,
                          file_path='requirements.txt' if ecosystem == 'pypi' else 'package-lock.json',
                          risk_level=risk_level, tags=['sca', f'ecosystem:{ecosystem}'])
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _advisory(self, advisory_id, package, *, cve=None, ecosystem='npm', version_range='< 2.0.0'):
        from models.native import NativeAdvisoryIntel
        row = NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem=ecosystem, package_name=package,
                                  vulnerable_version_range=version_range, first_patched_version='2.0.0',
                                  source='github_advisory')
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def _verdict_row(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        return self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)


class GhsaOnlyVerdictTestCase(_DbCase):

    def tearDown(self):
        # The sweep test reads every open finding in the schema: leave none behind.
        from models.native import NativeAdvisoryIntel, NativeFinding, NativeFindingAdvisoryVerdict
        self.db.session.rollback()
        self.db.session.query(NativeFindingAdvisoryVerdict).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(NativeAdvisoryIntel).delete()
        self.db.session.commit()
        super().tearDown()

    def test_match_against_the_advisory_rows_of_its_ghsa(self):
        finding = self._finding('axios')
        self._advisory(GHSA_A, 'axios', cve='CVE-2026-40001')
        self.db.session.commit()
        result = avs.evaluate_single_finding(finding, self.db.session)
        self.assertEqual(result['verdict'], 'match')
        self.assertEqual(result['advisory_ids'], [GHSA_A])
        self.assertIsNone(result['cve'], "the verdict keeps the scanner's blank cve")
        self.assertEqual(avs.verdict_identity_kind(result), avs.IDENTITY_ADVISORY_ID)

    def test_mismatch_and_where_the_advisory_s_package_is(self):
        finding = self._finding('axios-retry')
        owner = self._finding('axios', version='1.5.0')                     # same GHSA, on the advisory's package
        self._advisory(GHSA_A, 'axios')
        self.db.session.commit()
        result = avs.evaluate_single_finding(finding, self.db.session)
        self.assertEqual(result['verdict'], 'mismatch')
        self.assertEqual(result['relocated_to_finding_ids'], [owner.id])
        self.assertEqual(result['named_package_status']['state'], avs.NAMED_PACKAGE_RELOCATED)
        self.assertEqual(result['named_package_status']['cve'], GHSA_A, 'the card names the advisory')

    def test_a_sibling_reporting_the_resolved_cve_is_the_same_vulnerability(self):
        finding = self._finding('axios-retry', resolved_cve='CVE-2026-40002')
        owner = self._finding('axios', cve='CVE-2026-40002', advisory_id=None, version='1.5.0')
        other = self._finding('axios', cve='CVE-2026-49999', advisory_id=None, version='1.5.0')
        self._advisory(GHSA_A, 'axios', cve='CVE-2026-40002')
        self.db.session.commit()
        result = avs.evaluate_single_finding(finding, self.db.session)
        self.assertEqual(result['relocated_to_finding_ids'], [owner.id])
        self.assertNotIn(other.id, result['relocated_to_finding_ids'])

    def test_the_judge_and_the_ai_evidence_read_the_same_rows(self):
        from services.advisory_evidence_service import collect_advisory_evidence
        from services.advisory_identity import effective_cve
        resolved = self._finding('requests', resolved_cve='CVE-2026-40007', ecosystem='pypi')
        unresolved = self._finding('urllib3', advisory_id=GHSA_B, ecosystem='pypi')
        self._advisory(GHSA_A, 'requests', cve='CVE-2026-40007', ecosystem='PyPI')
        self._advisory('PYSEC-2026-7', 'requests', cve='CVE-2026-40007', ecosystem='PyPI')
        self._advisory(GHSA_B, 'urllib3', ecosystem='PyPI')
        self.db.session.commit()
        for finding, ids in ((resolved, [GHSA_A, 'PYSEC-2026-7']), (unresolved, [GHSA_B])):
            with self.subTest(finding=finding.component_name):
                judged = avs.evaluate_single_finding(finding, self.db.session)
                evidence = collect_advisory_evidence(effective_cve(finding), 'pypi', finding.component_name,
                                                     advisory_id=finding.advisory_id)
                self.assertEqual(judged['advisory_ids'], ids)
                self.assertEqual(evidence['advisory_ids'], ids)
                self.assertEqual(judged['verdict'], 'match')
                self.assertTrue(evidence['package_match'])
                self.assertIsNone(judged['cve'])

    def test_no_local_advisory_when_the_table_does_not_hold_the_ghsa(self):
        finding = self._finding('axios', advisory_id=GHSA_B)
        self._advisory(GHSA_A, 'axios')
        self.db.session.commit()
        self.assertEqual(avs.evaluate_single_finding(finding, self.db.session)['verdict'], 'no_local_advisory')

    def test_no_local_advisory_when_the_ghsa_names_only_another_ecosystem(self):
        finding = self._finding('axios', advisory_id=GHSA_C)
        self._advisory(GHSA_C, 'axios', ecosystem='PyPI')
        self.db.session.commit()
        self.assertEqual(avs.evaluate_single_finding(finding, self.db.session)['verdict'], 'no_local_advisory')

    def test_a_finding_with_a_cve_is_judged_by_its_cve_as_before(self):
        # The GHSA would say mismatch; the CVE's own rows say match. The CVE wins.
        finding = self._finding('axios', cve='CVE-2026-40003', advisory_id=GHSA_B)
        self._advisory('GHSA-mmmm-cccc-2222', 'axios', cve='CVE-2026-40003')
        self._advisory(GHSA_B, 'lodash')
        self.db.session.commit()
        result = avs.evaluate_single_finding(finding, self.db.session)
        self.assertEqual((result['verdict'], result['cve']), ('match', 'CVE-2026-40003'))

    def test_no_identity_at_all_stays_insufficient(self):
        finding = self._finding('axios', advisory_id=None)
        self.db.session.commit()
        self.assertEqual(avs.evaluate_single_finding(finding, self.db.session)['verdict'], 'insufficient_identity')

    def test_the_sweep_judges_ghsa_only_findings_and_writes_nothing_to_the_finding(self):
        from models.native import NativeFinding
        match = self._finding('axios')
        mismatch = self._finding('dompurify-helper', advisory_id=GHSA_B)
        unknown = self._finding('fast-uri', advisory_id=GHSA_C)
        nothing = self._finding('js-yaml', advisory_id=None)
        self._advisory(GHSA_A, 'axios')
        self._advisory(GHSA_B, 'dompurify')
        self.db.session.commit()

        stats = avs.recompute_advisory_verdicts(session=self.db.session)

        self.assertEqual(self._verdict_row(match).verdict, 'match')
        self.assertEqual(self._verdict_row(mismatch).verdict, 'mismatch')
        self.assertEqual(self._verdict_row(unknown).verdict, 'no_local_advisory')
        self.assertIsNone(self._verdict_row(nothing), 'no cve and no advisory id: not a sweep target, as before')
        self.assertEqual(stats['by_advisory_id'], 3)
        for finding in (match, mismatch, unknown):
            reloaded = self.db.session.get(NativeFinding, finding.id)
            self.assertIsNone(reloaded.cve, "the scanner's cve is never written")
            self.assertIsNone(self._verdict_row(finding).cve)
            self.assertTrue(reloaded.active)
            self.assertFalse(reloaded.false_p)

    def test_the_post_import_path_overwrites_an_old_insufficient_row(self):
        from models.native import NativeFindingAdvisoryVerdict
        finding = self._finding('axios')
        self._advisory(GHSA_A, 'axios')
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, verdict='insufficient_identity',
                                                         ecosystem='npm', package_name='axios'))
        self.db.session.commit()
        avs.recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        self.assertEqual(self._verdict_row(finding).verdict, 'match')

    def test_a_person_s_decision_survives_the_recompute(self):
        finding = self._finding('dompurify-helper', advisory_id=GHSA_B)
        self._advisory(GHSA_B, 'dompurify')
        self.db.session.commit()
        avs.recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        row = self._verdict_row(finding)
        row.human_action, row.human_action_by_id, row.human_action_notes = 'agree_kept_open', '7', 'checked'
        self.db.session.commit()
        avs.recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        row = self._verdict_row(finding)
        self.assertEqual((row.verdict, row.human_action, row.human_action_by_id, row.human_action_notes),
                         ('mismatch', 'agree_kept_open', '7', 'checked'))

    def test_the_suppression_export_leaves_ghsa_only_mismatches_out(self):
        # ADV-05's export is automation too (CI drops what it lists): it stays keyed on a valid scanner CVE.
        from services.suppression_service import get_pypi_mismatch_rules_for_project
        ghsa_only = self._finding('litellm-proxy-extras', advisory_id=GHSA_B, ecosystem='pypi')
        with_cve = self._finding('litellm-enterprise', cve='CVE-2026-40006', advisory_id=None, ecosystem='pypi')
        self._advisory(GHSA_B, 'litellm', ecosystem='PyPI')
        self._advisory(GHSA_C, 'litellm', cve='CVE-2026-40006', ecosystem='PyPI')
        self.db.session.commit()
        avs.recompute_advisory_verdicts(session=self.db.session, finding_ids=[ghsa_only.id, with_cve.id])
        self.assertEqual(self._verdict_row(ghsa_only).verdict, 'mismatch')
        rules = get_pypi_mismatch_rules_for_project(self.project_id, session=self.db.session)
        self.assertEqual([r['finding_ids'] for r in rules], [[with_cve.id]])

    def test_the_finding_page_s_same_advisory_filter(self):
        from models.native import NativeFinding
        finding = self._finding('axios-retry', resolved_cve='CVE-2026-40004')
        by_ghsa = self._finding('axios', version='1.5.0')
        by_cve = self._finding('axios', cve='cve-2026-40004 ', advisory_id=None, version='1.5.0')
        other = self._finding('axios', advisory_id=GHSA_B, version='1.5.0')
        self.db.session.commit()
        found = {f.id for f in self.db.session.query(NativeFinding).filter(
            NativeFinding.test_id == self.test.id, avs.same_advisory_predicate(finding))}
        self.assertEqual(found, {finding.id, by_ghsa.id, by_cve.id})
        self.assertNotIn(other.id, found)
        self.assertIsNone(avs.same_advisory_predicate(by_cve), 'a CVE finding keeps its own comparison')


class GhsaOnlyAutoDismissTestCase(_DbCase):
    """Closing on a GHSA-only verdict is a user decision; until then it is left to people."""

    def setUp(self):
        super().setUp()
        for patcher in (mock.patch.object(acs, 'auto_dismiss_enabled', return_value=True),
                        mock.patch('utils.async_sync.trigger_finding_sync')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _absent(self, finding, *, cve=None):
        from models.native import NativeFindingAdvisoryVerdict
        row = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='npm', package_name=finding.component_name, cve=cve,
            verdict='mismatch', advisory_ids=[GHSA_B],
            advisory_packages=[{'ecosystem': 'npm', 'canonical_ecosystem': 'npm', 'name': 'dompurify',
                                'vulnerable_version_range': '< 2.0.0'}],
            advisory_data_as_of=_now() - timedelta(days=1), content_result=acs.ABSENT, content_checked_at=_now(),
            content_evidence=[{'advisory_package': 'dompurify', 'advisory_version': '1.9.0',
                               'outcome': acs.DISJOINT, 'shared': 0, 'advisory_entries': 12, 'finding_entries': 4}])
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def test_a_ghsa_only_verdict_is_closed(self):
        finding = self._finding('dompurify-helper', advisory_id=GHSA_B)
        self._absent(finding)
        stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual(stats['dismissed'], 1)
        self.db.session.refresh(finding)
        self.assertTrue(finding.false_p)
        self.assertIsNotNone(self._verdict_row(finding).auto_action)

    def test_narrowing_the_allow_list_leaves_it_to_people(self):
        finding = self._finding('dompurify-helper', advisory_id=GHSA_B)
        self._absent(finding)
        with mock.patch.object(acs, 'AUTO_DISMISS_IDENTITY_KINDS', frozenset({avs.IDENTITY_CVE})):
            stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual(stats['dismissed'], 0)
        self.assertEqual(stats['blocked'], {acs.BLOCK_ADVISORY_ID_ONLY: 1})
        self.db.session.refresh(finding)
        self.assertTrue(finding.active)
        self.assertFalse(finding.false_p)
        self.assertIsNone(self._verdict_row(finding).auto_action)

    def test_the_same_shape_with_a_cve_is_closed(self):
        finding = self._finding('dompurify-helper', cve='CVE-2026-40005', advisory_id=None)
        self._absent(finding, cve='CVE-2026-40005')
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['dismissed'], 1)

    def test_the_dry_run_counts_it_as_closing(self):
        before = acs.dry_run_summary(self.db.session)
        finding = self._finding('dompurify-helper', advisory_id=GHSA_B)
        self._absent(finding)
        after = acs.dry_run_summary(self.db.session)
        self.assertEqual(after['would_close'] - before['would_close'], 1)
        self.assertEqual(after['left_to_people'].get(acs.BLOCK_ADVISORY_ID_ONLY, 0),
                         before['left_to_people'].get(acs.BLOCK_ADVISORY_ID_ONLY, 0))

    def test_the_dismissal_note_names_the_owner_by_the_same_advisory(self):
        finding = self._finding('dompurify-helper', advisory_id=GHSA_B)
        owner = self._finding('dompurify', advisory_id=GHSA_B, version='1.5.0')
        self._absent(finding)
        stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual(stats['dismissed'], 1)
        from models.native import NativeNote
        notes = ' '.join(n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=finding.id))
        self.assertIn(f'finding #{owner.id}', notes, 'the owner is found by the same advisory, not a blank cve')

    def test_a_sibling_reporting_the_same_ghsa_tracks_the_risk(self):
        finding = self._finding('dompurify-helper', advisory_id=GHSA_B)
        self._finding('dompurify', advisory_id=GHSA_B, version='1.5.0')
        verdict = self._absent(finding)
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, finding, verdict), [])

    def test_an_untracked_advisory_package_still_blocks_first(self):
        finding = self._finding('dompurify-helper', advisory_id=GHSA_B)
        self._finding('dompurify', advisory_id=GHSA_C, version='1.5.0')   # the package, another advisory
        verdict = self._absent(finding)
        self.assertEqual(acs.dismissal_blocker(self.db.session, finding, verdict), acs.BLOCK_RISK_UNTRACKED)


if __name__ == '__main__':
    unittest.main()
