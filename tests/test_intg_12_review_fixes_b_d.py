"""INTG-12 fixes for the part B and part D reviews (cloud/fix-intg12-reviews): what the review tests of
`test_review_intg12b_*.py` and `test_review_intg12d_*.py` do not cover.

- A grouping rule costs one issue per group, in the preview, in the opened-today counters and in a run alike.
- A person with a Project grant but no access to a product rule keeps its name on the finding card, with this
  Project's share of the usage only (organizer answer B Q2).
- An orphaned group closes its own state, and the delivery routes a member's change to it.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg12_support import RuleCase, naive_utc_now
from tests.intg12b_review_support import ReviewCase, card_of


class GroupingCostTest(RuleCase):

    def three_findings(self):
        """Two findings of one component and version and one of another: two groups, three findings."""
        first = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-1001')
        second = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-1002')
        third = self.sca_finding('jackson-databind', '2.9.0', cve='CVE-2020-2001')
        return [first, second, third]

    def evaluate(self, rule_id):
        from services import issue_rule_service as engine
        from services.issue_rule_view_service import evaluate_now
        rule = self.rule(rule_id)
        spec = engine.spec_of(rule)
        return evaluate_now(self.db.session, spec, rule_id, naive_utc_now(),
                            engine.decided_today(self.db.session, rule_id, naive_utc_now()))

    def test_the_preview_counts_one_issue_per_group_as_a_run_does(self):
        findings = self.three_findings()
        rule_id = self.make_rule(grouping='component_version', daily_cap=2)
        state = self.evaluate(rule_id)
        self.assertEqual(sorted(fid for fid, _pid in state['open']), sorted(findings))
        self.assertEqual(len(state['issue_openers']), 2, 'two groups, two issues')
        self.assertEqual(state['held'], {}, 'a daily limit of two issues holds nothing back')
        self.run_rules()
        self.assertEqual(sorted(self.decided_findings(rule_id)), sorted(findings), 'a run opens the same')

    def test_a_daily_limit_of_one_holds_back_the_second_group_only(self):
        findings = self.three_findings()
        rule_id = self.make_rule(grouping='component_version', daily_cap=1)
        state = self.evaluate(rule_id)
        self.assertEqual(sorted(state['held']), [findings[2]])
        self.assertEqual(state['held'][findings[2]][0], 'daily_cap')
        self.assertEqual(sorted(fid for fid, _pid in state['open']), sorted(findings[:2]))
        self.run_rules()
        self.assertEqual(sorted(self.decided_findings(rule_id)), sorted(findings[:2]), 'a run holds back the same')

    def test_a_finding_that_meets_an_open_group_costs_nothing(self):
        group_findings = [self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-1001')]
        rule_id = self.make_rule(grouping='component_version', daily_cap=1)
        self.run_rules()
        self.deliver()
        late = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-1002')
        other = self.sca_finding('jackson-databind', '2.9.0', cve='CVE-2020-2001')
        state = self.evaluate(rule_id)
        # The limit of one is spent by the first group; the late finding joins that group for nothing.
        self.assertEqual([fid for fid, _pid in state['open']], [late])
        self.assertEqual(sorted(state['held']), [other])
        self.run_rules()
        self.assertIn(late, self.decided_findings(rule_id))
        self.assertNotIn(other, self.decided_findings(rule_id))
        self.assertEqual(group_findings[0] in self.decided_findings(rule_id), True)

    def test_the_opened_today_counters_count_one_per_group(self):
        from services import issue_rule_service as engine
        from services.issue_rule_view_service import automatic_issues_today, used_today
        findings = self.three_findings()
        rule_id = self.make_rule(grouping='component_version', daily_cap=5)
        self.run_rules()
        self.assertEqual(len(self.decisions(rule_id)), 3, 'a decision per finding')
        now = naive_utc_now()
        self.assertEqual(engine.decided_today(self.db.session, rule_id, now), 2)
        self.assertEqual(used_today(self.db.session, [rule_id], now), {rule_id: 2})
        self.assertEqual(automatic_issues_today(self.db.session, now), {self.connection.id: 2})
        self.assertEqual(len(findings), 3)


class CardForAGrantWithoutRuleAccessTest(ReviewCase):

    def test_a_developer_keeps_the_product_rule_name_and_sees_this_projects_share_only(self):
        from models.native import NativeIssueRuleDecision
        other_project, other_finding = self.second_project()
        finding = self.make_finding('covered by a live product rule')
        name = 'Product rule for everyone'
        rule_id = self.make_rule(name=name, mode='live', scope_type='portfolio', scope_id=self.portfolio_id)
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=other_finding, outcome='staged',
                                                    decided_at=naive_utc_now()))
        self.db.session.commit()
        admin_card = card_of(self.finding_page('admin', finding))
        self.assertIn('1 of 20 issues opened today by this rule.', admin_card, 'control: the admin reads the total')
        card = card_of(self.finding_page('developer', finding))
        self.assertIn(name, card, 'the Project section names inherited rules to a person with a grant already')
        self.assertNotIn('1 of 20', card)
        self.assertIn('0 issues opened today by this rule in this project.', card)
        self.assertNotIn('data-open-rule', card, 'the rule page itself stays closed to them')


if __name__ == '__main__':
    unittest.main()
