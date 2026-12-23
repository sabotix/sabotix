"""Review of INTG-12 part A (branch review/intg12a, commit d073f0e): what the delivery does with an obligation a rule
staged earlier.

The engine checks every gate when it STAGES a creation (switch, rule enabled and live, exclusion, pending risk
acceptance, the Project's binding). The delivery then runs minutes to hours later (a paused or slow tracker, a backlog,
the 45 s run budget) and checks only that the finding is `active` and that the Project's binding is not refused. These
tests state the gates the setting's own warning text promises ("Off: no rule runs", "never for a finding a person closed
or excluded") for the moment the issue is actually opened. Each test stages with the engine, changes one thing as a
person would, then runs the delivery queue: no tracker call and no link may result.

Written against B and expected to FAIL on it; they pass once the delivery re-reads the gates for an obligation that
carries a `rule_id` (and for a binding, once it insists on the binding, never the legacy bridge).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg12_support import RuleCase


class StagedCreationGatesTest(RuleCase):

    def _stage_one(self, **rule_overrides):
        finding = self.make_finding('staged while everything was allowed')
        rule_id = self.make_rule(**rule_overrides)
        self.run_rules()
        self.assertEqual(self.staged_findings(), [finding], 'precondition: the live rule staged the creation')
        return finding, rule_id

    def assertNothingOpened(self, finding):
        self.assertEqual(self.tracker.names(), [], 'the delivery called the tracker')
        self.assertIsNone(self.link_of(finding), 'the delivery opened an issue')

    def test_switching_the_installation_switch_off_stops_creations_already_in_the_queue(self):
        finding, _rule = self._stage_one()
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.deliver()
        self.assertNothingOpened(finding)

    def test_disabling_the_rule_stops_its_creations_already_in_the_queue(self):
        from services import issue_rule_service as service
        finding, rule_id = self._stage_one()
        service.set_enabled(rule_id, False, self.admin)
        self.deliver()
        self.assertNothingOpened(finding)

    def test_deleting_the_rule_stops_its_creations_already_in_the_queue(self):
        from services import issue_rule_service as service
        finding, rule_id = self._stage_one()
        service.delete_rule(rule_id, self.admin)
        self.deliver()
        self.assertNothingOpened(finding)

    def test_putting_the_rule_back_to_dry_run_stops_its_creations_already_in_the_queue(self):
        from services import issue_rule_service as service
        finding, rule_id = self._stage_one()
        service.set_mode(rule_id, 'dry_run', self.admin)
        self.deliver()
        self.assertNothingOpened(finding)

    def test_a_persons_exclusion_made_after_staging_is_honoured_at_delivery(self):
        from services import issue_rule_service as service
        finding, _rule = self._stage_one()
        self.assertTrue(service.exclude_finding(finding, self.user('developer')))
        self.deliver()
        self.assertNothingOpened(finding)

    def test_a_risk_acceptance_requested_after_staging_is_honoured_at_delivery(self):
        """K58 a: a finding with a pending risk acceptance waits. The request came after the engine looked."""
        finding, _rule = self._stage_one()
        self.risk_acceptance(finding, status='pending')
        self.deliver()
        self.assertNothingOpened(finding)

    def test_a_deleted_binding_does_not_send_a_rule_creation_through_the_legacy_bridge(self):
        """`creation_decision` answers `allowed (legacy)` for ANY ref when the Project has no binding at all. A
        binding that is disabled is refused (and tested), one that is deleted after staging is not: the rule's issue
        would open in the old target through the bridge, though a rule's target must always come from the binding."""
        finding, _rule = self._stage_one()
        self.db.session.delete(self.binding())
        self.db.session.commit()
        self.deliver()
        self.assertNothingOpened(finding)


if __name__ == '__main__':
    unittest.main()
