"""INTG-12 final review fixes (branch cloud/fix-intg12final): what the review tests do not pin.

F1: the sweep stages a group's replacement issue once a day, and not while the switch is off.
N1/N2: a dead-lettered creation settles its decisions `skipped:creation_failed`; "Evaluate again" is the retry.
Rolling deploy: a row a newer pod staged (an unknown payload version) is left untouched, never failed or dead-lettered.
Rules page: the reason has a sentence, and the switch band says the decisions made while it was off stay.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg12_support import naive_utc_now
from tests.test_intg_12_group_lifecycle import LifecycleCase


class FinalFixesTest(LifecycleCase):

    def orphan(self, group_id):
        from models.dashboard import LINK_ORPHANED, IssueLink
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update(
            {'link_state': LINK_ORPHANED, 'last_error_class': 'issue_missing'})
        self.db.session.commit()

    def sweep(self):
        from services import issue_drift_service as drift
        return drift.stage_drifted_groups(self.db.session)

    def deliver_at(self, hours):
        from services.issue_delivery_service import Pacer, deliver_issue_obligations
        from tests.test_intg_02_outbox_delivery import FakeClock
        clock = FakeClock()
        tracker = self.tracker
        return deliver_issue_obligations(
            self.app, pacer=Pacer(clock=clock, sleep=clock.sleep), clock=clock, owner='later', recover=False,
            now=naive_utc_now() + timedelta(hours=hours),
            get_tracker=lambda tracker_type, connection_id=None: tracker)

    def until_dead(self, start):
        for step in range(1, 9):
            self.deliver_at(start + step * 3)

    # -- F1 -------------------------------------------------------------------------------------------------------

    def test_the_sweep_stages_the_replacement_once_and_the_new_issue_is_linked(self):
        group_id, _members = self.group_with_issue()
        self.orphan(group_id)
        self.assertEqual(self.sweep(), [group_id])
        self.assertEqual(self.sweep(), [], 'the replacement is already owed')
        self.deliver()
        link = self.group_link(group_id)
        self.assertTrue(link.is_linked, 'the orphaned row was replaced by a new issue')
        self.assertEqual(len(self.calls('create_issue')), 2)
        self.assertEqual(self.sweep(), [], 'a linked issue owes nothing')

    def test_the_sweep_stages_no_replacement_while_the_switch_is_off_or_the_rule_is_not_live(self):
        group_id, _members = self.group_with_issue()
        self.orphan(group_id)
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.assertEqual(self.sweep(), [])
        self.settings.set('ISSUE_RULES_ENABLED', 'true')
        from models.native import NativeIssueRule
        self.db.session.query(NativeIssueRule).update({'mode': 'dry_run'})
        self.db.session.commit()
        self.assertEqual(self.sweep(), [])

    def test_an_orphaned_group_with_only_closed_members_is_not_replaced(self):
        group_id, (first, second) = self.group_with_issue()
        self.orphan(group_id)
        self.close_finding(first)
        self.close_finding(second)
        self.assertEqual([g for g in self.sweep() if g == group_id], [group_id], 'its sync closes the group')
        self.assertEqual(self.group_creations()[-1].event_key, f'issue_group_create:{group_id}',
                         'no replacement creation was staged for a group nobody needs an issue for')

    # -- N1, N2 ---------------------------------------------------------------------------------------------------

    def test_a_group_creation_that_dead_lettered_settles_its_decisions_skipped_creation_failed(self):
        self.tracker.results['create_issue'] = (False, 'boom')
        first = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-1111')
        second = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-2222')
        rule_id = self.make_rule(grouping='component_version')
        self.run_rules()
        self.until_dead(0)
        self.assertEqual(self.decisions(rule_id),
                         [(first, 'skipped', 'creation_failed'), (second, 'skipped', 'creation_failed')])
        self.assertEqual([g.state for g in self.groups()], ['closed'])
        self.assertEqual(self.members(self.groups()[0].id), [])

    def test_evaluate_again_is_the_retry_of_a_dead_lettered_creation(self):
        from services import issue_rule_service
        self.tracker.results['create_issue'] = (False, 'boom')
        finding = self.make_finding('x', severity='High')
        rule_id = self.make_rule(grouping='none')
        self.run_rules()
        self.until_dead(0)
        self.assertEqual(self.decisions(rule_id), [(finding, 'skipped', 'creation_failed')])
        self.assertEqual(issue_rule_service.reset_decisions(rule_id, self.user('admin')), 1)
        self.tracker.results['create_issue'] = (True, {'number': 77, 'url': 'https://t/77'})
        self.run_rules()
        self.deliver()
        self.assertEqual(self.decisions(rule_id)[0][:2], (finding, 'created'))

    def test_the_reason_has_a_sentence(self):
        from services import issue_rule_view_service as view
        self.assertIn('Evaluate again', view.reason_sentence('creation_failed'))

    # -- the rolling deploy ---------------------------------------------------------------------------------------

    def test_a_row_of_a_newer_payload_version_is_left_untouched(self):
        from models.native import NativeLifecycleOutbox as Outbox
        from services import outbox_service
        from services.issue_delivery_service import DESTINATION, EVENT_CREATE, PAYLOAD_VERSION
        outbox_service.enqueue_committed(
            self.db.engine, event_type=EVENT_CREATE, event_key='issue_create:future:1', destinations=[DESTINATION],
            payload={'finding_id': 1}, aggregate_type='finding', aggregate_id=1, payload_version=PAYLOAD_VERSION + 1)
        for hours in (0, 4, 8, 12, 16, 20, 24, 28):
            self.deliver_at(hours)
        row = self.db.session.query(Outbox).filter_by(event_key='issue_create:future:1').one()
        self.assertEqual((row.status, row.last_error), ('pending', None))
        self.assertEqual(row.claim_count or 0, 0)


class SwitchBandTest(LifecycleCase):

    def test_the_switch_band_says_what_stays_after_the_switch_goes_on_again(self):
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        with self.app.test_request_context('/'):
            from flask import render_template_string
            html = render_template_string(
                "{% import 'issue_rules/_macros.html' as m with context %}{{ m.switch_band(admin=True, href='/x') }}")
        self.assertIn('Evaluate again', html)


if __name__ == '__main__':
    unittest.main()
