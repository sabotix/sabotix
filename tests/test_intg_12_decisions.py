"""INTG-12 part A: decisions, idempotency, limits, the dry-run to live step and the delivery of a staged creation
(plan §3.3 to §3.6).

One decision per rule and finding; the outbox key is the same on every run; a person's exclusion, a pending risk
acceptance, an existing link all keep the engine away; the issue the delivery opens carries `secops-auto` and the rule's
audit suffix, and writes `created` on the decision. The tracker is a recording fake behind the delivery's `get_tracker`.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg12_support import RuleCase, naive_utc_now


class OneDecisionTest(RuleCase):

    def test_a_live_rule_stages_one_obligation_and_one_decision_per_finding(self):
        a, b = self.make_finding('a'), self.make_finding('b')
        rule_id = self.make_rule()
        counts = self.run_rules()
        self.assertEqual((counts['staged'], counts['failed_rules']), (2, 0))
        self.assertEqual(self.decisions(rule_id), [(a, 'staged', None), (b, 'staged', None)])
        from models.native import NativeIssueRuleDecision as D
        ids = dict(self.db.session.query(D.finding_id, D.id).filter(D.rule_id == rule_id))
        keys = sorted(row.event_key for row in self.creations())
        self.assertEqual(keys, sorted(f'issue_create:rule:{rule_id}:{fid}:{ids[fid]}' for fid in (a, b)),
                         'the key names the rule, the finding and the decision (review F4)')

    def test_the_same_run_twice_stages_nothing_new(self):
        self.make_finding('a')
        rule_id = self.make_rule()
        self.run_rules()
        self.run_rules()
        self.assertEqual(len(self.creations()), 1)
        self.assertEqual(len(self.decisions(rule_id)), 1)

    def test_evaluate_again_keeps_a_queued_creation_so_it_is_not_staged_twice(self):
        """Review, part B note 3: "Evaluate again" deletes `would_create` and `skipped` decisions only. A creation still
        in the queue keeps its `staged` decision, so the next run neither stages it again nor frees its daily slot."""
        from services import issue_rule_service as service
        f = self.make_finding('a')
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual(service.reset_decisions(rule_id, self.user('owner')), 0)
        self.run_rules()
        self.assertEqual(len(self.creations()), 1)
        self.assertEqual(self.decisions(rule_id), [(f, 'staged', None)])
        self.assertEqual(service.decided_today(self.db.session, rule_id, naive_utc_now()), 1)

    def test_evaluate_again_keeps_created_and_clears_would_create_and_skipped(self):
        from models.native import NativeIssueRuleDecision
        from services import issue_rule_service as service
        created, skipped, dry = self.make_finding('created'), self.make_finding('skipped'), self.make_finding('dry')
        rule_id = self.make_rule()
        for finding, outcome, reason in ((created, 'created', None), (skipped, 'skipped', 'not_active'),
                                         (dry, 'would_create', None)):
            self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=finding, outcome=outcome,
                                                        reason=reason, decided_at=naive_utc_now()))
        self.db.session.commit()
        self.assertEqual(service.reset_decisions(rule_id, self.user('owner')), 2)
        self.assertEqual(self.decisions(rule_id), [(created, 'created', None)])

    def test_a_skipped_decision_cleared_by_evaluate_again_is_staged_under_a_new_key_and_opened(self):
        """Review F4: the delivery settles a creation for a finding a person closed meanwhile, with a terminal
        decision. The finding comes back; "Evaluate again" clears the decision and the next run stages it under a
        key the settled obligation does not hold, so the issue is really opened."""
        from models.native import NativeFinding
        from services import issue_rule_service as service
        f = self.make_finding('a')
        rule_id = self.make_rule()
        self.run_rules()
        row = self.db.session.get(NativeFinding, f)
        row.false_p, row.active = True, False
        self.db.session.commit()
        self.deliver()
        self.assertEqual(self.decisions(rule_id), [(f, 'skipped', 'not_active')])
        row = self.db.session.get(NativeFinding, f)
        row.false_p, row.active = False, True
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(len(self.creations()), 1, 'a terminal decision: the rule does not look again by itself')
        self.assertEqual(service.reset_decisions(rule_id, self.user('owner')), 1)
        self.run_rules()
        keys = [row.event_key for row in self.creations()]
        self.assertEqual(len(set(keys)), 2, keys)
        self.deliver()
        self.assertEqual(self.link_of(f).link_state, 'linked')
        self.assertEqual([outcome for _f, outcome, _r in self.decisions(rule_id)], ['created'])

    def test_the_audit_row_of_a_run_that_staged_is_the_systems_and_has_no_tracker_text(self):
        self.make_finding('secret title token-123')
        rule_id = self.make_rule(name='crit rule')
        self.run_rules()
        entries = self.audits('issue_rule_run')
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0].target_type, entries[0].target_id), ('issue_rule', str(rule_id)))
        self.assertNotIn('token-123', entries[0].detail)
        self.assertEqual(entries[0].user_email, 'system@secops.local')

    def test_a_run_that_stages_nothing_is_not_audited(self):
        self.make_rule()
        self.run_rules()
        self.assertEqual(self.audits('issue_rule_run'), [])


class DryRunTest(RuleCase):

    def test_a_dry_run_rule_writes_would_create_and_no_obligation(self):
        f = self.make_finding('a')
        rule_id = self.make_rule(mode='dry_run')
        counts = self.run_rules()
        self.assertEqual((counts['would_create'], counts['staged']), (1, 0))
        self.assertEqual(self.decisions(rule_id), [(f, 'would_create', None)])
        self.assertEqual(self.creations(), [])
        self.assertEqual(self.audits('issue_rule_run'), [])
        self.assertEqual(self.rule(rule_id).last_run_summary['would_create'], 1)

    def test_a_new_rule_is_born_in_dry_run_whatever_the_form_says(self):
        from services import issue_rule_service as service
        rule = service.create_rule(dict(name='new', scope_type='project', scope_id=self.project_id, mode='live'),
                                   self.user('owner'))
        self.assertEqual((rule.mode, rule.enabled), ('dry_run', True))
        (entry,) = self.audits('issue_rule_create')
        self.assertEqual(entry.target_id, str(rule.id))

    def test_going_live_needs_confirmation_clears_the_trial_and_opens_each_finding_once(self):
        from services import issue_rule_service as service
        f = self.make_finding('a')
        rule_id = self.make_rule(mode='dry_run')
        self.run_rules()
        with self.assertRaises(service.RuleInputError):
            service.set_mode(rule_id, 'live', self.user('owner'))
        self.assertEqual(self.rule(rule_id).mode, 'dry_run')
        service.set_mode(rule_id, 'live', self.user('owner'), confirmed=True)
        self.assertEqual(self.decisions(rule_id), [], 'the would_create rows are gone')
        (entry,) = self.audits('issue_rule_mode_change')
        self.assertIn('dry_run to live', entry.detail)
        self.run_rules()
        self.run_rules()
        self.assertEqual(self.decisions(rule_id), [(f, 'staged', None)])
        self.assertEqual(len(self.creations()), 1)

    def test_going_back_to_dry_run_keeps_the_decisions(self):
        from services import issue_rule_service as service
        f = self.make_finding('a')
        rule_id = self.make_rule(mode='live')
        self.run_rules()
        service.set_mode(rule_id, 'dry_run', self.user('owner'))
        self.assertEqual(self.decisions(rule_id), [(f, 'staged', None)])

    def test_the_daily_limit_holds_from_the_first_day_of_a_live_rule(self):
        from services import issue_rule_service as service
        for n in range(4):
            self.make_finding(f'f{n}')
        rule_id = self.make_rule(mode='dry_run', daily_cap=3)
        self.run_rules()
        self.assertEqual(len(self.decisions(rule_id)), 3)
        service.set_mode(rule_id, 'live', self.user('owner'), confirmed=True)
        self.run_rules()
        self.assertEqual(len(self.creations()), 3)


class WhoWritesTest(RuleCase):

    def _data(self, **extra):
        return dict(name='r', scope_type='project', scope_id=self.project_id, **extra)

    def test_project_rules_are_written_by_admin_sec_admin_and_owners_only(self):
        from services import issue_rule_service as service
        for level, allowed in (('admin', True), ('sec_admin', True), ('owner', True), ('maintainer', False),
                               ('developer', False)):
            with self.subTest(level):
                if allowed:
                    rule = service.create_rule(self._data(), self.user(level))
                    self.assertIsNotNone(rule.id)
                else:
                    with self.assertRaises(service.RuleInputError):
                        service.create_rule(self._data(), self.user(level))

    def test_portfolio_rules_are_admin_and_sec_admin_only(self):
        from models.native import NativeProject
        from services import issue_rule_service as service
        portfolio_id = self.db.session.get(NativeProject, self.project_id).prod_type_id
        data = dict(name='p', scope_type='portfolio', scope_id=portfolio_id)
        service.create_rule(data, self.user('sec_admin'))
        service.create_rule(data, self.user('admin'))
        for level in ('owner', 'maintainer', 'developer'):
            with self.subTest(level), self.assertRaises(service.RuleInputError):
                service.create_rule(data, self.user(level))

    def test_update_enable_reset_delete_are_audited_and_checked(self):
        from services import issue_rule_service as service
        f = self.make_finding('a')
        owner, dev = self.user('owner'), self.user('developer')
        rule = service.create_rule(self._data(severities=['High']), owner)
        service.update_rule(rule.id, {'daily_cap': 5, 'mode': 'live', 'scope_id': 999}, owner)
        row = self.rule(rule.id)
        self.assertEqual((row.daily_cap, row.mode, row.scope_id), (5, 'dry_run', self.project_id),
                         'update changes neither the mode nor the scope')
        service.set_enabled(rule.id, False, owner)
        service.set_enabled(rule.id, True, owner)
        for action in (lambda: service.update_rule(rule.id, {'daily_cap': 9}, dev),
                       lambda: service.set_enabled(rule.id, False, dev),
                       lambda: service.reset_decisions(rule.id, dev),
                       lambda: service.delete_rule(rule.id, dev)):
            with self.assertRaises(service.RuleInputError):
                action()
        self.run_rules()
        self.assertEqual(len(self.decisions(rule.id)), 1)
        self.assertEqual(service.reset_decisions(rule.id, owner), 1)
        self.assertEqual(self.decisions(rule.id), [])
        service.delete_rule(rule.id, owner)
        self.assertIsNone(self.rule(rule.id))
        actions = [entry.action for entry in self.audits_like('issue_rule_')]
        for expected in ('issue_rule_create', 'issue_rule_update', 'issue_rule_disable', 'issue_rule_enable',
                         'issue_rule_decision_reset', 'issue_rule_delete'):
            self.assertIn(expected, actions)
        self.assertIsNotNone(f)

    def audits_like(self, prefix):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter(AuditLog.action.like(prefix + '%')).order_by(AuditLog.id).all()

    def test_a_rule_that_does_not_pass_is_not_saved_at_all(self):
        from models.native import NativeIssueRule
        from services import issue_rule_service as service
        with self.assertRaises(service.RuleInputError):
            service.create_rule(self._data(severities=['High', 'Bogus']), self.user('owner'))
        self.assertEqual(self.db.session.query(NativeIssueRule).count(), 0)
        self.assertEqual(self.audits_like('issue_rule_create'), [])


class WhatTheEngineLeavesAloneTest(RuleCase):

    def test_a_person_s_exclusion_keeps_every_rule_away_and_is_reversible_and_audited(self):
        from services import issue_rule_service as service
        f = self.make_finding('a')
        rule_id = self.make_rule()
        self.assertTrue(service.exclude_finding(f, self.user('developer')))
        self.assertFalse(service.exclude_finding(f, self.user('developer')), 'already excluded')
        self.run_rules()
        self.assertEqual((self.creations(), self.decisions(rule_id)), ([], []))
        self.assertEqual(service.blocker_of(self.db.session, f), 'person_excluded')
        self.assertTrue(service.allow_finding(f, self.user('developer')))
        self.assertFalse(service.allow_finding(f, self.user('developer')))
        self.run_rules()
        self.assertEqual(self.staged_findings(), [f])
        self.assertEqual(len(self.audits('issue_rule_exclusion_add', f)), 1)
        self.assertEqual(len(self.audits('issue_rule_exclusion_remove', f)), 1)

    def test_a_pending_risk_acceptance_waits_and_the_finding_is_looked_at_again(self):
        from services import issue_rule_service as service
        f = self.make_finding('a')
        ra_id = self.risk_acceptance(f, status='pending')
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual((self.creations(), self.decisions(rule_id)), ([], []))
        self.assertEqual(service.blocker_of(self.db.session, f), 'pending_risk_acceptance')
        from models.native import NativeRiskAcceptance
        self.db.session.get(NativeRiskAcceptance, ra_id).status = 'rejected'
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [f])

    def test_a_reactivation_takes_back_the_two_skips_whose_reason_is_gone_and_no_other(self):
        """ISSUE-EVENTS-01 part D (Q3 a): `not_active` and `pending_risk_acceptance` are the reasons a re-import's
        reactivation removes; the others stay decided (K57)."""
        from services import issue_rule_service as service
        self.assertEqual(set(service.REACTIVATION_RESET_REASONS), {'not_active', 'pending_risk_acceptance'})
        self.assertTrue(set(service.REACTIVATION_RESET_REASONS) <= set(service.REASONS))
        f = self.make_finding('a')
        rule_id = self.make_rule()
        from models.native import NativeIssueRuleDecision as D
        self.db.session.add(D(rule_id=rule_id, finding_id=f, outcome='skipped', reason='not_active',
                              decided_at=naive_utc_now()))
        self.db.session.commit()
        self.run_rules()
        self.assertEqual((self.creations(), self.decisions(rule_id)), ([], [(f, 'skipped', 'not_active')]))

    def test_an_approved_risk_acceptance_closes_the_finding_for_the_engine(self):
        f = self.make_finding('a', risk_accepted=True)
        self.risk_acceptance(f, status='approved')
        self.make_rule()
        self.run_rules()
        self.assertEqual(self.creations(), [])

    def test_a_finding_with_any_link_gets_no_second_issue(self):
        from services import issue_rule_service as service
        linked = self.make_finding('linked')
        creating = self.make_finding('creating')
        orphaned = self.make_finding('orphaned')
        self.link(linked, number='1')
        self.link(creating, number='2', link_state='creating')
        self.link(orphaned, number='3', link_state='orphaned')
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual((self.creations(), self.decisions(rule_id)), ([], []))
        self.assertEqual([service.blocker_of(self.db.session, fid) for fid in (linked, creating, orphaned)],
                         ['already_linked', 'in_progress', 'orphaned'])

    def test_a_person_who_closes_or_replaces_the_auto_issue_does_not_get_it_back(self):
        f = self.make_finding('a')
        rule_id = self.make_rule()
        self.run_rules()
        self.deliver()
        link = self.link_of(f)
        self.assertIsNotNone(link)
        self.db.session.delete(link)       # the person replaced / unlinked it
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(self.decisions(rule_id), [(f, 'created', None)])
        self.assertEqual(len(self.creations()), 1, 'the decision is the rule\'s memory')

    def test_two_rules_that_match_one_finding_open_one_issue(self):
        f = self.make_finding('a')
        first = self.make_rule(name='first')
        second = self.make_rule(name='second')
        self.run_rules()
        self.assertEqual(self.staged_findings(), [f])
        self.assertEqual(self.decisions(first), [(f, 'staged', None)])
        self.assertEqual(self.decisions(second), [(f, 'skipped', 'already_linked')])
        self.run_rules()
        self.assertEqual(len(self.creations()), 1)

    def test_blocker_of_agrees_with_the_candidate_query(self):
        from services import issue_rule_service as service
        open_one = self.make_finding('open')
        closed = self.make_finding('closed', false_p=True)
        derived = self.make_finding('derived', derived_kind='relocated')
        young = self.make_finding('young', age_days=0)
        self.assertIsNone(service.blocker_of(self.db.session, open_one))
        self.assertEqual(service.blocker_of(self.db.session, closed), 'not_active')
        self.assertEqual(service.blocker_of(self.db.session, derived), 'derived')
        self.assertEqual(service.blocker_of(self.db.session, young), 'too_young')
        self.binding().enabled = False
        self.db.session.commit()
        self.assertEqual(service.blocker_of(self.db.session, open_one), 'binding_disabled')


class LimitsTest(RuleCase):

    def test_the_daily_limit_defers_the_rest_to_the_next_day_and_takes_the_highest_priority_first(self):
        low = self.make_finding('low', priority=100)
        top = self.make_finding('top', priority=900)
        mid = self.make_finding('mid', priority=500)
        rule_id = self.make_rule(daily_cap=2)
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([top, mid]))
        self.assertEqual(self.rule(rule_id).last_run_summary['deferred'], {'daily_cap': 1})
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([top, mid]), 'the same day adds nothing')
        # tomorrow: the decisions of today no longer count
        from models.native import NativeIssueRuleDecision as D
        self.db.session.query(D).update({D.decided_at: naive_utc_now() - timedelta(days=1, minutes=1)})
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([top, mid, low]))

    def test_a_run_stages_at_most_RUN_STAGE_CAP_per_connection(self):
        from services import issue_rule_service as service
        for n in range(service.RUN_STAGE_CAP + 5):
            self.make_finding(f'f{n}')
        rule_id = self.make_rule(daily_cap=500)
        self.run_rules()
        self.assertEqual(len(self.creations()), service.RUN_STAGE_CAP)
        self.assertEqual(self.rule(rule_id).last_run_summary['deferred'], {'run_cap': 5})
        self.run_rules()
        self.assertEqual(len(self.creations()), service.RUN_STAGE_CAP, 'the queue still holds a full cap (review F7)')
        self.mark_creations_delivered()
        self.run_rules()
        self.assertEqual(len(self.creations()), service.RUN_STAGE_CAP + 5, 'the next run takes the rest')

    def test_creations_still_waiting_count_against_the_cap_a_persons_too(self):
        """Review F7: the cap bounds what waits in the queue for a connection, so a person's bulk action is never stuck
        behind hours of a rule's work. A person's bulk creations for the bound Project count too."""
        from unittest.mock import patch
        from services import issue_rule_service as service
        from services.issue_delivery_service import stage_issue_creations
        from utils.audit import human_actor
        mine = self.make_finding('a person asked for this one', severity='Low')
        stage_issue_creations(self.db.session, [mine], 'grp/app', 'gitlab', 'https://dash',
                              actor=human_actor(self.admin))
        self.db.session.commit()
        for n in range(3):
            self.make_finding(f'f{n}')
        rule_id = self.make_rule(daily_cap=500, severities=['High'])
        with patch.object(service, 'RUN_STAGE_CAP', 2):
            self.run_rules()
        self.assertEqual(len(self.creations()), 2)
        self.assertEqual(self.rule(rule_id).last_run_summary['deferred'], {'run_cap': 2})

    def mark_creations_delivered(self):
        from models.native import NativeLifecycleOutbox
        self.db.session.query(NativeLifecycleOutbox).update({NativeLifecycleOutbox.status: 'delivered'})
        self.db.session.commit()

    def test_the_run_cap_is_shared_by_the_rules_of_one_connection(self):
        from services import issue_rule_service as service
        for n in range(service.RUN_STAGE_CAP):
            self.make_finding(f'a{n}', severity='High')
        for n in range(10):
            self.make_finding(f'b{n}', severity='Low')
        self.make_rule(name='high', severities=['High'], daily_cap=500)
        self.make_rule(name='low', severities=['Low'], daily_cap=500)
        self.run_rules()
        self.assertEqual(len(self.creations()), service.RUN_STAGE_CAP)

    def test_the_candidate_limit_bounds_a_rules_read(self):
        from unittest.mock import patch
        for n in range(6):
            self.make_finding(f'f{n}')
        rule_id = self.make_rule(daily_cap=500)
        with patch('services.issue_rule_service.RULE_CANDIDATE_LIMIT', 4):
            self.run_rules()
        self.assertEqual(len(self.decisions(rule_id)), 4)

    def test_a_rule_beyond_the_run_budget_waits_for_the_next_run(self):
        self.make_finding('a')
        self.make_rule(name='one')
        self.make_rule(name='two')
        ticks = iter([0.0, 0.0, 100.0, 100.0, 100.0])
        counts = self.run_rules(clock=lambda: next(ticks))
        self.assertEqual((counts['rules'], counts['deferred_rules']), (1, 1))


class DeliveryTest(RuleCase):

    def test_the_delivery_opens_the_issue_with_the_rule_label_and_audit_suffix_and_marks_the_decision(self):
        f = self.make_finding('a')
        rule_id = self.make_rule()
        self.run_rules()
        counts = self.deliver()
        self.assertEqual(counts['created'], 1)
        self.assertEqual(self.tracker.names(), ['create_issue'])
        self.assertIn('secops-auto', self.tracker.labels[0])
        self.assertIn('Vulnerability', self.tracker.labels[0])
        link = self.link_of(f)
        self.assertEqual((link.link_state, link.tracker_project_ref), ('linked', 'grp/app'))
        self.assertEqual(self.decisions(rule_id), [(f, 'created', None)])
        from models.native import NativeIssueRuleDecision
        self.assertEqual(self.db.session.query(NativeIssueRuleDecision.issue_link_id).scalar(), link.id)
        (entry,) = self.audits('issue_create', f)
        # AUDIT-11 part B: the finding, the rule by number and name, then the issue's address.
        self.assertIn(f'for finding #{f} "', entry.detail)
        self.assertIn(f' by rule #{rule_id} "Rule" \u00b7 http', entry.detail)
        self.assertEqual(entry.user_email, 'system@secops.local')
        self.assertEqual([row.status for row in self.creations()], ['delivered'])

    def test_a_bulk_creation_by_a_person_is_unchanged(self):
        """No labels, the bulk suffix, a per-click key: the rule hooks add nothing to the old path."""
        from services.issue_delivery_service import CREATE_DETAIL_SUFFIX, stage_issue_creations
        from utils.audit import human_actor
        f = self.make_finding('a')
        stage_issue_creations(self.db.session, [f], 'grp/app', 'gitlab', 'https://dash', actor=human_actor(self.admin))
        self.db.session.commit()
        (row,) = self.creations()
        self.assertRegex(row.event_key, r'^issue_create:[0-9a-f]{32}:\d+$')
        self.deliver()
        self.assertNotIn('secops-auto', self.tracker.labels[0])
        (entry,) = self.audits('issue_create', f)
        # AUDIT-11 part B: the bulk suffix still marks the row; the issue's address now follows it.
        self.assertIn(f'for finding #{f} "', entry.detail)
        self.assertIn(f'{CREATE_DETAIL_SUFFIX} · http', entry.detail)

    def test_a_binding_changed_after_staging_is_honoured_at_delivery(self):
        """The engine decides where from the binding it read; the delivery reads the binding again (INTG-05)."""
        f = self.make_finding('a')
        self.make_rule()
        self.run_rules()
        binding = self.binding()
        binding.enabled = False
        self.db.session.commit()
        counts = self.deliver()
        self.assertEqual(self.tracker.names(), [])
        self.assertIsNone(self.link_of(f))
        self.assertEqual((counts['skipped'], counts['refused']), (1, 0), 'settled, not a dead letter (review F1)')
        self.assertEqual([row.status for row in self.creations()], ['delivered'])
        self.assertEqual([(o, r) for _f, o, r in self.decisions()], [('skipped', 'binding_disabled')])

    def test_a_binding_removed_after_staging_settles_the_rule_creation_without_a_legacy_request(self):
        """Rules never use the bridge's legacy rule (plan §0.2): a Project left without a binding is a legacy target
        for a person, not for a rule. The queued creation is settled at once, with no tracker call, no retry and no
        dead letter, and its decision says why (organizer decision on review F1/F2; 7feba382 on intg-12-c expected
        a dead letter instead)."""
        f = self.make_finding('a')
        rule_id = self.make_rule()
        self.run_rules()
        self.db.session.delete(self.binding())
        self.db.session.commit()
        counts = self.deliver()
        self.assertEqual((counts['created'], counts['refused'], counts['skipped']), (0, 0, 1))
        self.assertEqual(self.tracker.names(), [], 'no tracker call, legacy or other')
        self.assertEqual(self.rec.calls, [], 'no request left the process')
        self.assertIsNone(self.link_of(f))
        (row,) = self.creations()
        self.assertEqual(row.status, 'delivered')
        self.assertEqual(self.decisions(rule_id), [(f, 'skipped', 'no_binding')])

    def test_a_persons_bulk_creation_for_an_unbound_project_keeps_the_legacy_rule(self):
        from services.issue_delivery_service import stage_issue_creations
        from utils.audit import human_actor
        self.db.session.delete(self.binding())
        self.db.session.commit()
        f = self.make_finding('a')
        stage_issue_creations(self.db.session, [f], 'grp/app', 'gitlab', 'https://dash', actor=human_actor(self.admin))
        self.db.session.commit()
        counts = self.deliver()
        self.assertEqual(counts['created'], 1)
        self.assertEqual(self.link_of(f).link_state, 'linked')

    def test_the_creation_itself_refuses_a_legacy_target_when_a_binding_is_required(self):
        from services import issue_creation_service as creation
        from services.issue_tracker.errors import TARGET_REFUSED, error_class_of
        self.db.session.delete(self.binding())
        self.db.session.commit()
        f = self.make_finding('a')
        refused = creation.create_issue_for_finding(f, 'grp/app', 'gitlab', tracker=self.tracker,
                                                    binding_required=True)
        self.assertEqual((refused.status, error_class_of(refused.error)), (creation.FAILED, TARGET_REFUSED))
        self.assertEqual(self.tracker.names(), [])
        self.assertIsNone(self.link_of(f))

    def test_a_finding_linked_by_a_person_before_the_delivery_ends_the_rule_decision(self):
        """Review F4: the delivery finds the issue a person opened meanwhile; the decision says already linked."""
        f = self.make_finding('a')
        rule_id = self.make_rule()
        self.run_rules()
        self.link(f, number='9')
        self.deliver()
        self.assertEqual(self.tracker.names(), [])
        self.assertEqual(self.decisions(rule_id), [(f, 'skipped', 'already_linked')])


class DeletionTest(RuleCase):

    def test_deleting_a_finding_removes_its_decisions_and_exclusion(self):
        from models.native import NativeIssueRuleDecision, NativeIssueRuleExclusion
        from services import issue_rule_service as service
        from services.finding_deletion_service import delete_findings_in_scope, finding_scope_for_ids
        f = self.make_finding('a')
        self.make_rule()
        self.run_rules()
        service.exclude_finding(f, self.user('developer'))
        delete_findings_in_scope(self.db.session, finding_scope_for_ids([f]))
        self.db.session.commit()
        self.assertEqual(self.db.session.query(NativeIssueRuleDecision).count(), 0)
        self.assertEqual(self.db.session.query(NativeIssueRuleExclusion).count(), 0)

    def test_deleting_a_project_removes_its_rules_and_keeps_a_portfolio_rule(self):
        from models.native import NativeIssueRule, NativeProject
        from services.finding_deletion_service import delete_product
        self.make_finding('a')
        project_rule = self.make_rule(name='project')
        portfolio_id = self.db.session.get(NativeProject, self.project_id).prod_type_id
        portfolio_rule = self.make_rule(name='portfolio', scope_type='portfolio', scope_id=portfolio_id)
        self.run_rules()
        # the binding references the Project and is removed with it by delete_product
        result = delete_product(self.db.session, self.project_id)
        self.db.session.commit()
        self.assertEqual(result.rows_deleted.get('n_issue_rule'), 1)
        remaining = {rule.id for rule in self.db.session.query(NativeIssueRule)}
        self.assertEqual(remaining, {portfolio_rule})
        self.assertNotIn(project_rule, remaining)


if __name__ == '__main__':
    unittest.main()
