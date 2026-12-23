"""FEED-ENRICH-01 part 5: the readers of `n_advisory_enrichment`, each in the one direction it may move a decision.

- name verdict (`advisory_verdict_service.evaluate_single_finding`): a `cpe_package` bridge or an `alias` naming the
  finding's package turns `mismatch` into `match`; nothing else changes, and the stored advisory packages do not;
- ranges: a derived fix version widens a `<= last affected` range beside the record's own, so the ADV-09 state and the
  untracked-risk hold see more affected versions; a derived version at or below the bound, or a record with a fixed
  version, changes nothing;
- confirmation (`cpe_package_confirmation.package_confirmation`): the enrichment naming the finding's own package is
  one more signal, for any scanner, and blocks ADV-13's dismissal;
- presence (`depends_on` / `starter_of`, ADV-09): an advisory package no finding of the test names, brought in by a
  package the test holds, is listed at an unknown version, so `absent` or `patched` becomes `unknown`; the class-G dry
  run takes the row's kind as its label, and nothing else of its rows changes;
- the scanned file's name (`artifact_file_name`): a file that is one of the advisory's packages in range holds the
  finding (ADV-13 `file_is_advisory_package`) and keeps the content result off `absent`;
- without rows (or with rows of other CVEs) every one of these answers is what it was before the readers existed;
- a model's row nobody reviewed is read by none of them.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import advisory_enrichment_service as enrichment
from tests.feed_enrich_01_support import (BOOT, EnrichmentCase, JLINE_CVE, LITELLM_CVE, SPRING_CVE, STARTER_TOMCAT,
                                          STARTER_WEB, TERSER_CVE, TOMCAT_CORE, TOMCAT_CVE, TOMCAT_STARTER_ROW, XERCES,
                                          XERCES_CVE, XERCES_FILE_ROW, file_name_row, llm, rule, starter_row)

TERSER_BRIDGE = {'ecosystem': 'npm', 'package': 'html-minifier-terser', 'range': '<= 7.2.0'}
LITELLM_FIX = {'ecosystem': 'pypi', 'package': 'litellm', 'version': '1.65.4'}
JLINE_ALIAS = {'relation': 'relocation', 'ecosystem': 'maven', 'package': 'org.jline:jline'}


class WidenRangeTestCase(unittest.TestCase):

    def test_only_a_single_last_affected_bound_widens(self):
        cases = [
            ('<= 1.60.0', ['1.65.4'], '< 1.65.4'),
            ('>= 1.0, <= 1.60.0', ['1.65.4', '1.61.0'], '>= 1.0, < 1.65.4'),
            ('<= 1.60.0', ['1.60.0', '1.59'], None),           # never narrows, never the same bound
            ('< 1.60.0', ['1.65.4'], None),                    # the record has a fix bound already
            ('== 1.60.0', ['1.65.4'], None),
            ('<= 1.0, <= 2.0', ['3.0'], None),
            ('<= banana', ['1.0'], None),
            ('', ['1.0'], None),
            ('<= 1.60.0', ['not a version', None], None),
        ]
        for version_range, versions, expected in cases:
            with self.subTest(range=version_range, versions=versions):
                self.assertEqual(enrichment.widen_range('pypi', version_range, versions), expected)
        self.assertEqual(enrichment.widen_range('maven', '<= 6.1.0', ['6.1.6', '6.1.0.RELEASE']), '< 6.1.6')

    def test_more_affected_is_never_less_cautious(self):
        self.assertIs(enrichment.more_affected(False, True), True)
        self.assertIs(enrichment.more_affected(True, False), True)
        self.assertIs(enrichment.more_affected(False, None), None)
        self.assertIs(enrichment.more_affected(None, False), None)
        self.assertIs(enrichment.more_affected(False, False), False)
        self.assertIs(enrichment.more_affected(False), False)


class VerdictReaderTestCase(EnrichmentCase):

    def test_a_cpe_bridge_naming_the_package_turns_the_mismatch_into_a_match(self):
        finding, _verdict = self.terser()
        before = self.judged(finding)
        self.assertEqual(before['verdict'], 'mismatch')
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        after = self.judged(finding)
        self.assertEqual(after['verdict'], 'match')
        self.assertEqual(after['enrichment'], {'from': 'mismatch', 'names': ['html-minifier-terser']})
        self.assertEqual(after['advisory_packages'], before['advisory_packages'], 'the stored packages do not change')
        self.assertIsNone(after['named_package_status'])

    def test_a_bridge_promotes_only_a_version_its_range_holds_or_cannot_judge(self):
        cases = [('7.2.0', TERSER_BRIDGE, 'match'),                          # inside `<= 7.2.0`
                 ('7.2.1', TERSER_BRIDGE, 'mismatch'),                       # clearly outside: not this release
                 ('banana', TERSER_BRIDGE, 'match'),                         # not comparable: unknown is not permission
                 ('7.2.1', dict(TERSER_BRIDGE, range='*'), 'match'),         # no range stated
                 ('7.2.1', dict(TERSER_BRIDGE, range=None), 'match'),
                 ('7.2.1', dict(TERSER_BRIDGE, range='<= seven'), 'match')]  # a range that does not parse
        for version, bridge, expected in cases:
            with self.subTest(version=version, range=bridge.get('range')):
                self._clear_enrichment()
                finding, _verdict = self.terser(version=version)
                self.assertEqual(self.judged(finding)['verdict'], 'mismatch')
                self.enrich(rule(TERSER_CVE, 'cpe_package', bridge))
                self.assertEqual(self.judged(finding)['verdict'], expected)

    def test_an_alias_of_the_advisory_package_turns_the_mismatch_into_a_match(self):
        finding, _verdict = self.jline()
        self.assertEqual(self.judged(finding)['verdict'], 'mismatch')
        self.enrich(rule(JLINE_CVE, 'alias', JLINE_ALIAS, ecosystem='maven', package='jline:jline'))
        self.assertEqual(self.judged(finding)['verdict'], 'match')

    def test_a_curated_package_alias_counts_without_a_cve(self):
        finding, _verdict = self.jline()
        self.enrich(rule(None, 'alias', JLINE_ALIAS, ecosystem='Maven', package='jline:jline', derived_by='curated',
                         source='curated'))
        self.assertEqual(self.judged(finding)['verdict'], 'match')

    def test_rows_that_do_not_name_the_finding_change_nothing(self):
        finding, _verdict = self.terser()
        self.enrich(rule(TERSER_CVE, 'cpe_package', dict(TERSER_BRIDGE, package='something-else')),
                    rule(TERSER_CVE, 'cpe_package', dict(TERSER_BRIDGE, ecosystem='pypi')),
                    rule(TERSER_CVE, 'alias', {'relation': 'fork', 'ecosystem': 'npm', 'package': 'html-minifier-terser'},
                         ecosystem='npm', package='not-the-advisory-package'),
                    rule('CVE-2099-9999', 'cpe_package', TERSER_BRIDGE))
        result = self.judged(finding)
        self.assertEqual(result['verdict'], 'mismatch')
        self.assertNotIn('enrichment', result)

    def test_an_unreviewed_model_row_is_not_read(self):
        finding, _verdict = self.terser()
        self.enrich_unreviewed(TERSER_CVE, 'cpe_package', TERSER_BRIDGE)
        self.assertEqual(self.judged(finding)['verdict'], 'mismatch')
        self.enrich(llm(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))       # reviewed: read
        self.assertEqual(self.judged(finding)['verdict'], 'match')

    def test_the_sweep_stores_the_promotion_and_counts_it(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        finding, _verdict = self.terser()
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        stats = recompute_advisory_verdicts(self.db.session, finding_ids=[finding.id])
        self.assertEqual((stats['match'], stats['enrichment_promoted']), (1, 1))
        row = self.fresh(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual(row.verdict, 'match')
        self.assertEqual([p['name'] for p in row.advisory_packages], ['html-minifier'])


class RangeReaderTestCase(EnrichmentCase):

    def test_a_derived_fix_widens_the_range_over_a_held_version(self):
        finding, _verdict = self.litellm()
        before = self.judged(finding)
        self.assertEqual((before['verdict'], before['named_package_status']['state']), ('mismatch', 'patched'))
        self.enrich(llm(LITELLM_CVE, 'fixed_version_derived', LITELLM_FIX, ecosystem='pypi', package='litellm'))
        after = self.judged(finding)
        self.assertEqual((after['verdict'], after['named_package_status']['state']), ('mismatch', 'affected_untracked'))
        self.assertEqual(after['named_package_status']['packages'][0]['fixed_in'], [], 'not a first patched version')
        self.assertEqual(after['advisory_packages'], before['advisory_packages'])

    def test_a_derived_version_at_or_below_the_bound_or_beside_a_fix_changes_nothing(self):
        finding, _verdict = self.litellm()
        self.enrich(llm(LITELLM_CVE, 'fixed_version_derived', dict(LITELLM_FIX, version='1.60.0')),
                    llm(LITELLM_CVE, 'fixed_version_derived', dict(LITELLM_FIX, version='1.50.0')))
        self.assertEqual(self.judged(finding)['named_package_status']['state'], 'patched')
        self.intel(LITELLM_CVE, 'PyPI', 'litellm', '>= 1.0, <= 1.61.0', fixed='1.61.1', advisory_id='GHSA-other-0001')
        self.enrich(llm(LITELLM_CVE, 'fixed_version_derived', LITELLM_FIX))
        state = self.judged(finding)['named_package_status']
        # The second record has a fix: no widening there; the first one's `<= 1.60.0` is widened.
        self.assertEqual(state['state'], 'affected_untracked')

    def test_an_unreviewed_derived_fix_is_not_read(self):
        finding, verdict = self.litellm()
        self.enrich_unreviewed(LITELLM_CVE, 'fixed_version_derived', LITELLM_FIX)
        self.assertEqual(self.judged(finding)['named_package_status']['state'], 'patched')
        self.assertEqual(self.untracked(finding, verdict), [])

    def test_the_untracked_risk_hold_reads_the_widened_range(self):
        from services import advisory_content_service as acs
        finding, verdict = self.litellm()
        self.assertEqual(self.untracked(finding, verdict), [])
        self.assertIsNone(self.blocker(finding, verdict))
        self.enrich(llm(LITELLM_CVE, 'fixed_version_derived', LITELLM_FIX))
        self.assertEqual(self.untracked(finding, verdict), [{'package': 'litellm', 'version': '1.62.0', 'in_range': True}])
        self.assertEqual(self.blocker(finding, verdict), acs.BLOCK_RISK_UNTRACKED)

    def test_the_scanned_file_in_the_widened_range_blocks_the_dismissal(self):
        from services import advisory_content_service as acs
        finding, verdict = self.spring()
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict, session=self.db.session))
        self.enrich(llm(SPRING_CVE, 'fixed_version_derived',
                        {'ecosystem': 'maven', 'package': 'org.springframework:spring-webmvc', 'version': '6.1.6'}))
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict), 'without a session: as before ADV-28 part 5')
        hit = acs.file_is_advisory_package(finding, verdict, session=self.db.session)
        self.assertEqual((hit['package'], hit['version'], hit['in_range']),
                         ('org.springframework:spring-webmvc', '6.1.5', True))
        self.assertEqual(self.blocker(finding, verdict), acs.BLOCK_FILE_IS_ADVISORY_PACKAGE)

    def test_the_content_comparison_never_reads_the_widened_range(self):
        from services import advisory_content_service as acs
        finding, verdict = self.litellm()
        self.enrich(llm(LITELLM_CVE, 'fixed_version_derived', LITELLM_FIX))
        self.assertEqual(acs.advisory_ranges('pypi', verdict.advisory_packages),
                         ({'litellm': ['<= 1.60.0']}, {}))
        self.assertEqual(acs.advisory_fingerprint(verdict), verdict.content_advisory_fingerprint)


class ConfirmationReaderTestCase(EnrichmentCase):

    def test_a_bridge_naming_the_package_at_its_version_confirms_it(self):
        from services.cpe_package_confirmation import PACKAGE_CONFIRMED
        finding, verdict = self.terser()
        self.assertEqual(self.confirmation(finding), [])
        self.assertIsNone(self.blocker(finding, verdict))
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.assertEqual(self.confirmation(finding), ['advisory_enrichment_names_package'])
        self.assertEqual(self.blocker(finding, verdict), PACKAGE_CONFIRMED)

    def test_outside_the_bridge_range_there_is_no_signal(self):
        finding, _verdict = self.terser(version='7.2.1')
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.assertEqual(self.confirmation(finding), [])

    def test_a_bridge_without_a_range_or_an_unreadable_one_confirms(self):
        finding, _verdict = self.terser(version='7.2.1')
        self.enrich(rule(TERSER_CVE, 'cpe_package', dict(TERSER_BRIDGE, range='*')))
        self.assertEqual(self.confirmation(finding), ['advisory_enrichment_names_package'])

    def test_any_scanner_not_only_dependency_check(self):
        finding, _verdict = self.terser(tags=['sca', 'ecosystem:npm'])
        self.enrich(rule(TERSER_CVE, 'cpe_package', TERSER_BRIDGE))
        self.assertEqual(self.confirmation(finding), ['advisory_enrichment_names_package'])

    def test_an_alias_of_an_advisory_package_confirms(self):
        finding, _verdict = self.jline()
        self.enrich(rule(JLINE_CVE, 'alias', JLINE_ALIAS, ecosystem='maven', package='jline:jline'))
        self.assertEqual(self.confirmation(finding), ['advisory_enrichment_names_package'])

    def test_an_alias_to_a_package_the_advisory_does_not_name_does_not(self):
        finding, _verdict = self.jline()
        self.enrich(rule(JLINE_CVE, 'alias', JLINE_ALIAS, ecosystem='maven', package='other:jline-thing'))
        self.assertEqual(self.confirmation(finding), [])

    def test_an_unreviewed_model_row_confirms_nothing(self):
        finding, _verdict = self.terser()
        self.enrich_unreviewed(TERSER_CVE, 'cpe_package', TERSER_BRIDGE)
        self.assertEqual(self.confirmation(finding), [])


AUTOCONFIGURE = f'{BOOT}:spring-boot-autoconfigure'
STARTER_JETTY = f'{BOOT}:spring-boot-starter-jetty'
CLASS_G_CVE = 'CVE-2026-41001'


class DependantReaderTestCase(EnrichmentCase):
    """`depends_on` / `starter_of` in ADV-09 (`_named_package_status`)."""

    def status(self, finding):
        result = self.judged(finding)
        self.assertEqual(result['verdict'], 'mismatch')
        return result['named_package_status']

    def test_a_starter_the_test_holds_makes_the_absent_module_unknown(self):
        from services.advisory_verdict_service import blocks_fp_agreement
        finding, _verdict = self.tomcat()
        before = self.status(finding)
        self.assertEqual((before['state'], before['packages']), ('absent', []))
        self.assertFalse(blocks_fp_agreement(before))
        self.enrich(starter_row(TOMCAT_CVE))
        after = self.status(finding)
        self.assertEqual(after['state'], 'unknown')
        self.assertEqual(after['packages'], [{'name': TOMCAT_CORE, 'version': None, 'affected': None, 'fixed_in': [],
                                              'finding_ids': [finding.id],
                                              'brought_in_by': {'package': STARTER_WEB, 'relation': 'starter_of'}}])
        self.assertTrue(blocks_fp_agreement(after), "the finding is the CVE's only record: no FP agreement")

    def test_a_row_of_a_release_line_reads_like_one_without_the_line(self):
        # The producer marks the rows of a curated bundle's older release line (`value.line`, `evidence.line`); the
        # reader ignores the key, so such a row holds like any other, and a line row equal to the newest release's row
        # in what the reader returns is one entry.
        finding, _verdict = self.tomcat()
        line_value = dict(TOMCAT_STARTER_ROW, line='3.5')
        self.enrich(starter_row(TOMCAT_CVE, line_value, evidence={'version': '3.5.16', 'release': '3.5.16',
                                                                   'line': '3.5'}))
        after = self.status(finding)
        self.assertEqual(after['state'], 'unknown')
        self.assertEqual(after['packages'][0]['brought_in_by'], {'package': STARTER_WEB, 'relation': 'starter_of'})
        self.enrich(starter_row(TOMCAT_CVE))
        found = enrichment.brought_in_by(self.db.session, keys=[TOMCAT_CVE], ecosystem='maven',
                                         packages=[TOMCAT_CORE])
        self.assertEqual(found, {TOMCAT_CORE: [{'package': STARTER_WEB, 'relation': 'starter_of',
                                                'via': [STARTER_TOMCAT]}]})
        self.assertEqual(self.status(finding)['state'], 'unknown')

    def test_a_starter_in_between_brings_it_in_too(self):
        finding, _verdict = self.tomcat(name='spring-boot-starter-tomcat')
        self.enrich(starter_row(TOMCAT_CVE))
        after = self.status(finding)
        self.assertEqual(after['state'], 'unknown')
        self.assertEqual(after['packages'][0]['brought_in_by'], {'package': STARTER_TOMCAT, 'relation': 'starter_of'})

    def test_a_sibling_starter_brings_it_in_for_another_finding(self):
        finding, _verdict = self.tomcat(name='some-other-lib', group='org.example')
        self.finding('spring-boot-starter-web', '3.5.9', group=BOOT, cve='CVE-2099-0003')
        self.db.session.commit()
        self.assertEqual(self.status(finding)['state'], 'absent')
        self.enrich(starter_row(TOMCAT_CVE))
        self.assertEqual(self.status(finding)['state'], 'unknown')

    def test_rows_that_do_not_apply_change_nothing(self):
        finding, _verdict = self.tomcat()
        self.enrich(starter_row(TOMCAT_CVE, dict(TOMCAT_STARTER_ROW, package='org.example:elsewhere-starter', via=[])),
                    starter_row(TOMCAT_CVE, module='org.example:not-the-advisory-package'),
                    starter_row(TOMCAT_CVE, dict(TOMCAT_STARTER_ROW, package=TOMCAT_CORE, via=[]), kind='depends_on'),
                    starter_row('CVE-2099-9999'),
                    starter_row(TOMCAT_CVE, dict(TOMCAT_STARTER_ROW, ecosystem='npm'), ecosystem='npm'))
        self.assertEqual(self.status(finding), {'state': 'absent', 'cve': TOMCAT_CVE, 'packages': [],
                                                'finding_ids': []})

    def test_a_patched_package_beside_a_brought_in_one_is_unknown(self):
        finding, _verdict = self.tomcat(packages=[(TOMCAT_CORE, '< 10.1.40'), ('org.example:present-lib', '< 1.0')])
        self.finding('present-lib', '2.0', group='org.example', cve='CVE-2099-0002')
        self.db.session.commit()
        self.assertEqual(self.status(finding)['state'], 'patched')
        self.enrich(starter_row(TOMCAT_CVE))
        self.assertEqual(self.status(finding)['state'], 'unknown')

    def test_an_advisory_package_a_finding_names_keeps_its_own_entry(self):
        finding, _verdict = self.tomcat()
        self.finding('tomcat-embed-core', '10.1.50', group='org.apache.tomcat.embed', cve='CVE-2099-0004')
        self.db.session.commit()
        before = self.status(finding)
        self.assertEqual(before['state'], 'patched')
        self.enrich(starter_row(TOMCAT_CVE))
        self.assertEqual(self.status(finding), before)

    def test_the_unknown_state_opens_no_relocation_derived_finding(self):
        from services import derived_finding_service as derived
        from services.advisory_verdict_service import recompute_advisory_verdicts
        finding, _verdict = self.tomcat()
        self.enrich(starter_row(TOMCAT_CVE))
        recompute_advisory_verdicts(self.db.session, finding_ids=[finding.id])
        result = derived.evaluate(self.db.session, finding_ids=[finding.id])
        self.assertEqual(result['targets'], {})
        self.assertEqual([entry['reason'] for entry in result['findings']], [derived.REASON_STATE_UNKNOWN])

    def test_an_unreviewed_model_row_is_not_read(self):
        finding, _verdict = self.tomcat()
        self.enrich_unreviewed(TOMCAT_CVE, 'starter_of', TOMCAT_STARTER_ROW, ecosystem='maven', package=TOMCAT_CORE)
        self.assertEqual(self.status(finding)['state'], 'absent')


class RelationLabelTestCase(EnrichmentCase):
    """`depends_on` / `starter_of` in the class-G dry run (`derived_finding_service._relation`)."""

    def starter(self, name='spring-boot-starter-jetty'):
        finding = self.finding(name, '3.5.9', group=BOOT, cve=CLASS_G_CVE)
        return finding, self.verdict(finding, [(AUTOCONFIGURE, '>= 3.5.0, < 3.5.10')])

    def rows(self, finding, verdict):
        from services import derived_finding_service as derived
        self.db.session.expire_all()
        return derived.absent_advisory_packages(self.db.session, finding, verdict, {})

    def test_the_row_kind_replaces_the_pattern_label(self):
        finding, verdict = self.starter()
        self.assertEqual(self.rows(finding, verdict), [{'package': AUTOCONFIGURE, 'version': '3.5.9',
                                                         'relation': 'starter', 'state': 'same_group'}])
        self.enrich(starter_row(CLASS_G_CVE, {'ecosystem': 'maven', 'package': STARTER_JETTY, 'depth': 1, 'via': []},
                                module=AUTOCONFIGURE))
        self.assertEqual(self.rows(finding, verdict), [{'package': AUTOCONFIGURE, 'version': '3.5.9',
                                                         'relation': 'starter_of', 'state': 'same_group'}])

    def test_a_package_no_pattern_knows_gets_the_row_label_and_the_count_follows(self):
        from services import advisory_content_service as acs
        finding, verdict = self.starter(name='spring-boot-devtools')
        self.assertEqual(self.rows(finding, verdict)[0]['relation'], 'same_group')
        self.enrich(starter_row(CLASS_G_CVE, {'ecosystem': 'maven', 'package': f'{BOOT}:spring-boot-devtools',
                                              'depth': 1, 'via': []}, module=AUTOCONFIGURE, kind='depends_on'))
        self.assertEqual(self.rows(finding, verdict)[0]['relation'], 'depends_on')
        self.assertEqual(acs.dry_run_summary(self.db.session)['absent_package']['by_relation'], {'depends_on': 1})

    def test_a_row_for_another_starter_or_cve_keeps_the_pattern_label(self):
        finding, verdict = self.starter()
        self.enrich(starter_row(CLASS_G_CVE, {'ecosystem': 'maven', 'package': f'{BOOT}:spring-boot-starter-web',
                                              'depth': 1, 'via': []}, module=AUTOCONFIGURE),
                    starter_row('CVE-2099-9999', {'ecosystem': 'maven', 'package': STARTER_JETTY, 'depth': 1,
                                                  'via': []}, module=AUTOCONFIGURE))
        self.assertEqual(self.rows(finding, verdict)[0]['relation'], 'starter')


class FileNameReaderTestCase(EnrichmentCase):
    """`artifact_file_name` in the content check (`file_is_advisory_package`, `check_finding`)."""

    def test_the_file_name_says_the_file_is_the_advisory_package_and_holds_it(self):
        from services import advisory_content_service as acs
        finding, verdict = self.xerces()
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict, session=self.db.session))
        self.assertIsNone(self.blocker(finding, verdict))
        self.enrich(file_name_row(XERCES_CVE))
        self.assertEqual(acs.file_is_advisory_package(finding, verdict, session=self.db.session),
                         {'package': XERCES, 'version': '2.12.1', 'in_range': True, 'file': 'xercesImpl-2.12.1.jar',
                          'scanner_package': 'xercesImpl', 'source': acs.SOURCE_ARTIFACT_FILE_NAME})
        self.assertEqual(self.blocker(finding, verdict), acs.BLOCK_FILE_IS_ADVISORY_PACKAGE)
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict),
                          'without a session (the class-G "file is in the scan" question): as before')

    def test_rows_that_do_not_name_the_file_in_range_change_nothing(self):
        from services import advisory_content_service as acs
        finding, verdict = self.xerces(version='2.12.2')
        self.enrich(file_name_row(XERCES_CVE, dict(XERCES_FILE_ROW, file_name='xercesImpl-2.12.2.jar',
                                                   version='2.12.2')),                       # outside the range
                    file_name_row(XERCES_CVE),                                                 # another file
                    file_name_row('CVE-2099-9999', dict(XERCES_FILE_ROW, file_name='xercesImpl-2.12.2.jar')),
                    file_name_row(XERCES_CVE, dict(XERCES_FILE_ROW, package='xerces:other',
                                                   file_name='xercesImpl-2.12.2.jar')))     # not the advisory's
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict, session=self.db.session))
        self.assertIsNone(self.blocker(finding, verdict))

    def test_an_unreviewed_model_row_is_not_read(self):
        from services import advisory_content_service as acs
        finding, verdict = self.xerces()
        self.enrich_unreviewed(XERCES_CVE, 'artifact_file_name', XERCES_FILE_ROW, ecosystem='maven', package=XERCES)
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict, session=self.db.session))

    def test_the_content_check_never_calls_the_named_file_absent(self):
        from services import advisory_content_service as acs
        finding, verdict = self.xerces()

        def disjoint(ctx, ecosystem, package, version, advisory_package, ranges, scan=None, first_patched=None):
            return {'advisory_package': advisory_package, 'outcome': acs.DISJOINT}

        with mock.patch.object(acs, 'check_pair', side_effect=disjoint):
            ctx = acs.ContentContext(session=self.db.session, catalog=None)
            result, evidence = acs.check_finding(ctx, finding, verdict)
            self.assertEqual(result, acs.ABSENT)
            self.assertNotIn('artifact_file_name', evidence[0])
            self.enrich(file_name_row(XERCES_CVE))
            ctx = acs.ContentContext(session=self.db.session, catalog=None)
            result, evidence = acs.check_finding(ctx, finding, verdict)
        self.assertEqual(result, acs.UNDECIDED)
        self.assertEqual(evidence[0]['artifact_file_name'], {'package': XERCES, 'version': '2.12.1', 'in_range': True,
                                                              'file': 'xercesImpl-2.12.1.jar'})


class WithoutRowsTestCase(EnrichmentCase):
    """The new readers change nothing where no row applies: an empty table, or rows of other CVEs only."""

    def answers(self):
        from services import advisory_content_service as acs
        from services import derived_finding_service as derived
        found = []
        for finding, verdict in self.cases:
            self.db.session.expire_all()
            judged = self.judged(finding)
            found.append((judged['verdict'], judged['named_package_status'], self.blocker(finding, verdict),
                          acs.file_is_advisory_package(finding, verdict, session=self.db.session),
                          derived.absent_advisory_packages(self.db.session, finding, verdict, {})))
        return found

    def test_an_empty_table_and_rows_of_other_cves_give_the_same_answers(self):
        self.cases = [self.tomcat(), self.xerces()]
        finding = self.finding('spring-boot-starter-jetty', '3.5.9', group=BOOT, cve=CLASS_G_CVE)
        self.cases.append((finding, self.verdict(finding, [(AUTOCONFIGURE, '< 3.5.10')])))
        empty = self.answers()
        self.assertEqual([item[1]['state'] for item in empty[:2]], ['absent', 'absent'])
        self.assertEqual([item[3] for item in empty], [None, None, None])
        self.assertEqual(empty[2][4][0]['relation'], 'starter')
        other = 'CVE-2099-9999'
        self.enrich(starter_row(other), file_name_row(other),
                    starter_row(other, {'ecosystem': 'maven', 'package': STARTER_JETTY, 'depth': 1, 'via': []},
                                module=AUTOCONFIGURE))
        self.assertEqual(self.answers(), empty)


if __name__ == '__main__':
    unittest.main()
