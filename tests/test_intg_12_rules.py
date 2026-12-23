"""INTG-12 part A: what a rule matches (plan §3.1) and what stops it (§3.5).

Each criterion has a test that a matching finding is staged and a non-matching one is not. The engine's output is read at
the outbox (`issue_create` obligations) and the decision table; no tracker is called in this file.
"""
import os
import sys
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg12_support import RuleCase, naive_utc_now


class CriteriaTest(RuleCase):

    def staged_after(self, **rule):
        rule_id = self.make_rule(**rule)
        self.run_rules()
        return self.staged_findings(), rule_id

    def test_a_rule_without_criteria_matches_every_open_finding(self):
        a, b = self.make_finding('a'), self.make_finding('b', severity='Low')
        staged, _rule = self.staged_after()
        self.assertEqual(staged, sorted([a, b]))

    def test_severity(self):
        crit = self.make_finding('c', severity='Critical')
        self.make_finding('l', severity='Low')
        staged, _ = self.staged_after(severities=['Critical', 'High'])
        self.assertEqual(staged, [crit])

    def test_risk_level_and_unscored(self):
        urgent = self.make_finding('u', risk_level='urgent')
        self.make_finding('m', risk_level='medium')
        none = self.make_finding('n', risk_level=None)
        self.make_finding('blank', risk_level='')
        staged, _ = self.staged_after(risk_levels=['urgent'])
        self.assertEqual(staged, [urgent])
        self.db.session.execute(self.db.text('DELETE FROM n_lifecycle_outbox'))
        self.db.session.commit()
        rule_id = self.make_rule(name='unscored', risk_levels=['unscored'])
        self.run_rules()
        self.assertIn(none, self.decided_findings(rule_id))
        self.assertNotIn(urgent, self.decided_findings(rule_id))

    def test_urgent_and_kev_findings_match_unlike_the_auto_risk_acceptance_rules(self):
        kev = self.make_finding('kev', risk_level='urgent', cve='CVE-2024-0001')
        self.make_finding('no intel', cve='CVE-2024-0002')
        self.intel('CVE-2024-0001', kev=True)
        staged, _ = self.staged_after(kev_only=True)
        self.assertEqual(staged, [kev])

    def test_kev_is_read_from_the_live_table_not_the_findings_own_column(self):
        stale = self.make_finding('stale', cve='CVE-2024-0003', kev_listed=True)
        staged, _ = self.staged_after(kev_only=True)
        self.assertNotIn(stale, staged)

    def test_the_cve_a_ghsa_finding_resolved_to_counts(self):
        resolved = self.make_finding('ghsa', cve=None, resolved_cve='CVE-2024-0004')
        self.intel('CVE-2024-0004', kev=True)
        staged, _ = self.staged_after(kev_only=True)
        self.assertEqual(staged, [resolved])

    def test_epss_minimum_and_a_missing_score_never_matches(self):
        high = self.make_finding('high', cve='CVE-2024-0010')
        self.make_finding('low', cve='CVE-2024-0011')
        self.make_finding('unknown', cve='CVE-2024-0012')
        self.intel('CVE-2024-0010', epss=0.8)
        self.intel('CVE-2024-0011', epss=0.1)
        staged, _ = self.staged_after(epss_min=0.5)
        self.assertEqual(staged, [high])

    def test_scanner(self):
        mine = self.make_finding('mine')
        self.make_finding('other', test_id=self.other_test('semgrep-like'))
        staged, _ = self.staged_after(scanners=['intg02c tool'])
        self.assertEqual(staged, [mine])

    def test_category_uses_the_stored_classification_and_classifies_the_rest_in_memory(self):
        from models.dashboard import FindingClassification
        stored = self.make_finding('stored')
        self.db.session.add(FindingClassification(finding_id=stored, source_type='sast'))
        wrong = self.make_finding('wrong')
        self.db.session.add(FindingClassification(finding_id=wrong, source_type='os'))
        unclassified = self.make_finding('unclassified')
        self.db.session.commit()
        with patch('services.findings_service.FindingsService._determine_auto_classification_values',
                   return_value='sast'):
            staged, _ = self.staged_after(categories=['sast'])
        self.assertEqual(staged, sorted([stored, unclassified]))
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.query(FindingClassification).filter_by(finding_id=unclassified).first(),
                          'the engine stores no classification (review F5); the finding page does, on a visit')

    def test_an_unclassified_finding_of_another_category_is_not_stored_and_not_staged(self):
        from models.dashboard import FindingClassification
        other = self.make_finding('dast')
        rule_id = self.make_rule(categories=['sast'])
        with patch('services.findings_service.FindingsService._determine_auto_classification_values',
                   return_value='dast'):
            self.run_rules()
        self.assertEqual(self.staged_findings(), [])
        self.assertEqual(self.decided_findings(rule_id), [])
        self.assertIsNone(self.db.session.query(FindingClassification).filter_by(finding_id=other).first())

    def test_findings_of_other_categories_at_the_top_cannot_starve_a_match_below_them(self):
        """Review F5: the category is read in memory, so the query cannot leave the others out. A pass reads at most
        RULE_SCAN_LIMIT rows and keeps its place; the next run reads on from there and reaches the match."""
        from services import issue_rule_service as service
        others = [self.make_finding(f'other {n}', component='other', priority=900 - n) for n in range(5)]
        match = self.make_finding('the one', component='match', priority=100)

        def category(**fields):
            return 'sast' if fields.get('component_name') == 'match' else 'dast'
        rule_id = self.make_rule(categories=['sast'])
        with patch('services.findings_service.FindingsService._determine_auto_classification_values',
                   side_effect=category), \
                patch.object(service, 'RULE_CANDIDATE_LIMIT', 2), patch.object(service, 'RULE_SCAN_LIMIT', 4):
            self.run_rules()
            self.assertEqual(self.staged_findings(), [], 'the first pass read four rows of other categories')
            self.assertEqual(self.rule(rule_id).last_run_summary['resume_after'], [900 - 3, others[3]])
            self.run_rules()
            self.assertEqual(self.staged_findings(), [match])
            self.assertNotIn('resume_after', self.rule(rule_id).last_run_summary, 'the read reached the end')
            self.run_rules()
        self.assertEqual(self.staged_findings(), [match])

    def test_cwe_in_any_of_the_spellings_scanners_write(self):
        a = self.make_finding('a', cwe='CWE-89')
        b = self.make_finding('b', cwe='89')
        self.make_finding('c', cwe='CWE-79')
        staged, _ = self.staged_after(cwes=['cwe-89'])
        self.assertEqual(staged, sorted([a, b]))

    def test_component_pattern_is_a_case_insensitive_substring_where_only_the_percent_sign_is_a_wildcard(self):
        hit = self.make_finding('hit', component='Log4J-core')
        spring = self.make_finding('spring', component='spring-web')
        under = self.make_finding('under', component='log4jxcore')
        staged, _ = self.staged_after(component_pattern='log4j-')
        self.assertEqual(staged, [hit])
        self.db.session.execute(self.db.text('DELETE FROM n_lifecycle_outbox'))
        self.db.session.commit()
        wild = self.make_rule(name='wild', component_pattern='spr%web')
        self.run_rules()
        self.assertEqual(self.decided_findings(wild), [spring], 'a percent sign stands for any text')
        underscore = self.make_rule(name='underscore', component_pattern='log4j_core')
        self.run_rules()
        self.assertEqual(self.decided_findings(underscore), [], 'an underscore matches only an underscore')
        self.assertNotIn(under, self.decided_findings(underscore))

    def test_environments(self):
        from models.native import NativeEnvironment
        first = self.make_finding('in env 1')
        second_env = NativeEnvironment(name='second', product_id=self.project_id)
        self.db.session.add(second_env)
        self.db.session.flush()
        from datetime import date
        from models.native import NativeScanTool, NativeTest
        tool = self.db.session.query(NativeScanTool).first()
        test = NativeTest(environment_id=second_env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.commit()
        self.make_finding('in env 2', test_id=test.id)
        staged, _ = self.staged_after(environments=[self.environment_id])
        self.assertEqual(staged, [first])

    def test_a_portfolio_rule_covers_every_bound_project_of_the_portfolio(self):
        from models.native import NativeEnvironment, NativeIssueTrackerBinding, NativeProject, NativeScanTool, NativeTest
        from datetime import date
        mine = self.make_finding('mine')
        portfolio_id = self.db.session.get(NativeProject, self.project_id).prod_type_id
        sibling = NativeProject(name='sibling-project', prod_type_id=portfolio_id)
        unbound = NativeProject(name='unbound-project', prod_type_id=portfolio_id)
        self.db.session.add_all([sibling, unbound])
        self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).first()
        found = {}
        for project in (sibling, unbound):
            env = NativeEnvironment(name='e', product_id=project.id)
            self.db.session.add(env)
            self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            self.db.session.add(test)
            self.db.session.flush()
            found[project.name] = test.id
        self.db.session.add(NativeIssueTrackerBinding(project_id=sibling.id, connection_id=self.connection.id,
                                                      target_ref='grp/sibling', enabled=True))
        self.db.session.commit()
        sib = self.make_finding('sib', test_id=found['sibling-project'])
        self.make_finding('unb', test_id=found['unbound-project'])
        rule_id = self.make_rule(scope_type='portfolio', scope_id=portfolio_id)
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([mine, sib]))
        refs = {row.payload_json for row in self.creations()}
        self.assertTrue(any('grp/sibling' in ref for ref in refs))
        summary = self.rule(rule_id).last_run_summary
        self.assertEqual(summary['projects_without_destination'], {'no_binding': 1})


class WhatNeverOpensTest(RuleCase):

    def test_findings_a_person_closed_or_the_scanner_did_are_not_candidates(self):
        for flag in ('false_p', 'out_of_scope', 'duplicate', 'risk_accepted', 'mitigated'):
            self.make_finding(flag, **{flag: True})
        self.make_finding('inactive', active=False)
        open_one = self.make_finding('open')
        self.make_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [open_one])

    def test_a_derived_finding_is_left_to_its_source(self):
        self.make_finding('derived', derived_kind='relocated')
        self.make_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])

    def test_the_age_floor_is_the_rules_minimum_and_never_under_a_minute(self):
        """ISSUE-EVENTS-01 (owner Q1 a): the floor was an hour (K56 a) and is one minute for every rule."""
        young = self.make_finding('young', age_days=0)
        self.db.session.execute(self.db.text("UPDATE n_finding SET created = :t WHERE id = :i"),
                                {'t': naive_utc_now() - timedelta(seconds=30), 'i': young})
        a_minute_old = self.make_finding('a minute', age_days=0)
        self.db.session.execute(self.db.text("UPDATE n_finding SET created = :t WHERE id = :i"),
                                {'t': naive_utc_now() - timedelta(seconds=90), 'i': a_minute_old})
        old_enough = self.make_finding('two days', age_days=2)
        self.db.session.commit()
        self.make_rule(min_age_days=0)
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([a_minute_old, old_enough]),
                         'zero days still waits the one-minute floor')
        self.db.session.execute(self.db.text('DELETE FROM n_lifecycle_outbox'))
        self.db.session.commit()
        strict = self.make_rule(name='strict', min_age_days=5)
        self.run_rules()
        self.assertNotIn(old_enough, self.decided_findings(strict))

    def test_a_project_without_a_binding_gets_nothing_and_no_decision(self):
        from models.native import NativeIssueTrackerBinding
        self.make_finding('f')
        self.db.session.query(NativeIssueTrackerBinding).delete()
        self.db.session.commit()
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual((self.staged_findings(), self.decisions(rule_id)), ([], []))
        self.assertEqual(self.rule(rule_id).last_run_summary['projects_without_destination'], {'no_binding': 1})

    def test_the_legacy_bridge_is_not_offered_to_rules(self):
        """A Project with only an environment repository address (the bridge) opens nothing."""
        from models.native import NativeIssueTrackerBinding
        self.make_finding('f')
        self.db.session.query(NativeIssueTrackerBinding).delete()
        self.db.session.commit()
        from services.issue_target_service import bound_targets
        self.assertTrue(bound_targets(self.project_id, 'gitlab'), 'the bridge does offer a target here')
        self.make_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])

    def test_a_disabled_binding_or_a_connection_without_issues_opens_nothing(self):
        self.make_finding('f')
        binding = self.binding()
        binding.enabled = False
        self.db.session.commit()
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])
        self.assertEqual(self.rule(rule_id).last_run_summary['projects_without_destination'],
                         {'binding_disabled': 1})
        binding = self.binding()
        binding.enabled = True
        binding.connection.issues_enabled = False
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])

    def test_a_connection_the_poll_paused_is_skipped_without_a_decision_and_tried_again(self):
        f = self.make_finding('f')
        connection = self.connection
        connection.poll_paused_until = naive_utc_now() + timedelta(minutes=30)
        self.db.session.commit()
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual((self.staged_findings(), self.decisions(rule_id)), ([], []))
        self.assertEqual(self.rule(rule_id).last_run_summary['projects_without_destination'],
                         {'connection_paused': 1})
        connection.poll_paused_until = None
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [f])


class InvalidRuleTest(RuleCase):

    def test_a_stored_rule_that_does_not_read_opens_nothing_and_is_not_narrowed(self):
        self.make_finding('f', severity='High')
        # 'Severe' is not a severity: the rule must not become "everything", nor "High only".
        bad = self.make_rule(name='bad', severities=['Severe', 'High'])
        good = self.make_rule(name='good', severities=['Low'])
        counts = self.run_rules()
        self.assertEqual((counts['skipped_rules'], counts['rules']), (1, 2))
        self.assertEqual(self.staged_findings(), [])
        self.assertEqual(self.rule(bad).last_run_summary['problem'], 'invalid')
        self.assertEqual(self.rule(good).last_run_summary['staged'], 0)

    def test_each_kind_of_corruption_is_refused_as_a_whole(self):
        from services import issue_rule_service as service
        base = dict(name='r', scope_type='project', scope_id=self.project_id)
        service.clean_rule(base)
        corrupt = [
            dict(severities=['Bogus']), dict(risk_levels=['panic']), dict(categories=['web']),
            dict(cwes=['CWE-x']), dict(scanners=['no such scanner']), dict(epss_min=1.5), dict(epss_min='x'),
            dict(min_age_days=-1), dict(min_age_days=9999), dict(daily_cap=0), dict(daily_cap=100000),
            dict(grouping='bogus'), dict(mode='auto'),
            dict(environments=[999999]), dict(scope_type='team'), dict(scope_id=999999), dict(name='  '),
            dict(name='x' * 101), dict(component_pattern='x' * 201),
        ]
        for extra in corrupt:
            with self.subTest(extra), self.assertRaises(service.RuleInputError):
                service.clean_rule(dict(base, **extra))

    def test_a_portfolio_rule_cannot_name_environments(self):
        from models.native import NativeProject
        from services import issue_rule_service as service
        portfolio_id = self.db.session.get(NativeProject, self.project_id).prod_type_id
        with self.assertRaises(service.RuleInputError):
            service.clean_rule(dict(name='p', scope_type='portfolio', scope_id=portfolio_id,
                                    environments=[self.environment_id]))

    def test_the_component_grouping_is_accepted_since_part_c(self):
        """Part C lifted part A's refusal: the grouping passes validation, and a stored rule runs (a finding with no
        component version still gets its own issue; tests/test_intg_12_grouping.py has the groups)."""
        from services import issue_rule_service as service
        service.clean_rule(dict(name='r', scope_type='project', scope_id=self.project_id,
                                grouping='component_version'))
        f = self.make_finding('f')
        rule_id = self.make_rule(grouping='component_version')
        counts = self.run_rules()
        self.assertEqual((counts['skipped_rules'], self.staged_findings()), (0, [f]))
        self.assertNotIn('problem', self.rule(rule_id).last_run_summary)

    def test_a_disabled_rule_does_not_run(self):
        self.make_finding('f')
        self.make_rule(enabled=False)
        counts = self.run_rules()
        self.assertEqual((counts['rules'], self.staged_findings()), (0, []))


if __name__ == '__main__':
    unittest.main()
