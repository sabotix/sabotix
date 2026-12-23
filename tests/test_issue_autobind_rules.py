"""ISSUE-AUTOBIND-01 part A: issue rules see the automatic target (plan §3.1, §4.4, §10 part A).

- `destinations_for` resolves a Project with no binding row to the repository's GitLab project and stops skipping it
  with `no_binding`; with the switch off it skips as before. The reason of a Project without a target is the problem code
  of the resolution (never the rules' own `switched_off`, which means something else).
- A rule on such a Project stages an obligation, the delivery goes through the connection, and `binding_only` accepts the
  resolved target and still refuses the legacy bridge. The queue cap counts the Project's backlog on its connection.
- Existing `issue_link`s keep their connection and path when the address changes.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.issue_autobind_support import AutoCase  # noqa: E402


class DestinationsTest(AutoCase):

    def test_a_project_without_a_binding_resolves_to_the_repository(self):
        usable, refused = self.destinations()
        self.assertEqual(refused, {})
        destination = usable[self.project_id]
        self.assertEqual((destination.tracker_type, destination.project_ref, destination.connection_id),
                         ('gitlab', 'grp/app', self.connection.id))

    def test_switch_off_it_skips_as_today(self):
        from services import issue_rule_service as rules
        self.auto(False)
        usable, refused = self.destinations()
        self.assertEqual((usable, refused), ({}, {self.project_id: rules.REASON_NO_BINDING}))

    def test_a_row_wins_and_a_disabled_row_stops_resolution(self):
        from services import issue_rule_service as rules
        row = self.bind('chosen/here')
        self.assertEqual(self.destinations()[0][self.project_id].project_ref, 'chosen/here')
        row.enabled = False
        self.db.session.commit()
        usable, refused = self.destinations()
        self.assertEqual((usable, refused), ({}, {self.project_id: rules.REASON_BINDING_DISABLED}))

    def test_the_problem_codes_are_the_reasons(self):
        from services import issue_rule_service as rules
        expected = {}
        self.connection.issues_enabled = False
        self.db.session.commit()
        expected['connection_issues_off'] = self.destinations()[1][self.project_id]
        self.connection.issues_enabled = True
        self.connection.enabled = False
        self.db.session.commit()
        expected['connection_disabled'] = self.destinations()[1][self.project_id]
        self.connection.enabled = True
        self.db.session.commit()
        self.address(None)
        expected['no_repository_address'] = self.destinations()[1][self.project_id]
        self.address('https://elsewhere.example.org/a/b')
        expected['host_without_connection'] = self.destinations()[1][self.project_id]
        self.address('https://gitlab.example.com/')
        expected['address_not_a_target'] = self.destinations()[1][self.project_id]
        self.address('https://gitlab.example.com/grp/app')
        self.add_environment('https://gitlab.example.com/grp/two')
        expected['ambiguous_addresses'] = self.destinations()[1][self.project_id]
        for code, reason in expected.items():
            self.assertEqual(reason, code)
            self.assertIn(code, rules.REASONS)
        self.make_connection(name='Cloud GitHub', host='github.com', provider='github', edition='cloud')
        self.address('https://github.com/acme/widget')
        from models.native import NativeEnvironment
        self.db.session.query(NativeEnvironment).filter_by(name='second').delete()
        self.db.session.commit()
        self.assertEqual(self.destinations()[1][self.project_id], 'provider_not_automatic')

    def test_every_automatic_reason_has_a_sentence_and_a_name(self):
        from services import issue_rule_service as rules
        from services import issue_rule_view_service as view
        from services import issue_target_service as targets
        for code in rules.AUTO_TARGET_REASONS:
            with self.subTest(code=code):
                self.assertIn(code, targets.PROBLEM_MSGID)
                self.assertEqual(view.reason_sentence(code), targets.problem_sentence(code))
                self.assertNotEqual(view.reason_sentence(code), '')
                self.assertNotEqual(view.reason_name(code), '')
                self.assertIn(code, view.WAITING_REASONS)

    def test_a_paused_connection_still_pauses_an_automatic_target(self):
        from datetime import timedelta
        from services import issue_rule_service as rules
        self.connection.poll_paused_until = rules._now() + timedelta(hours=1)
        self.db.session.commit()
        self.assertEqual(self.destinations()[1], {self.project_id: rules.REASON_CONNECTION_PAUSED})


class RuleRunTest(AutoCase):

    def test_a_rule_stages_an_obligation_and_the_delivery_goes_through_the_connection(self):
        from models.dashboard import IssueLink
        finding = self.make_finding('SQLi in login')
        rule_id = self.make_rule()
        summary = self.run_rules()
        self.assertEqual(self.staged_findings(), [finding])
        self.assertEqual([(f, o, r) for f, o, r in self.decisions(rule_id)], [(finding, 'staged', None)])
        self.assertNotIn('projects_without_destination', self.rule(rule_id).last_run_summary)
        self.assertIsNone(self.binding(), 'the run wrote no binding row')
        asked = self.deliver_recording()
        self.assertEqual(asked, [('gitlab', self.connection.id)])
        self.assertEqual(self.tracker.calls[0][:2], ('create_issue', 'grp/app'))
        self.db.session.expire_all()
        link = self.db.session.query(IssueLink).filter_by(finding_id=finding).one()
        self.assertEqual((link.tracker_project_ref, link.connection_id, link.link_state),
                         ('grp/app', self.connection.id, 'linked'))
        self.assertEqual(summary['staged'], 1)

    def test_a_dry_run_says_would_create(self):
        finding = self.make_finding('SQLi in login')
        rule_id = self.make_rule(mode='dry_run')
        self.run_rules()
        self.assertEqual(self.decisions(rule_id), [(finding, 'would_create', None)])
        self.assertEqual(self.staged_findings(), [])

    def test_switch_off_nothing_is_staged_and_the_summary_says_no_binding(self):
        self.make_finding('SQLi in login')
        rule_id = self.make_rule()
        self.auto(False)
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])
        self.assertEqual(self.rule(rule_id).last_run_summary['projects_without_destination'], {'no_binding': 1})

    def test_issues_off_the_summary_names_the_problem(self):
        self.make_finding('SQLi in login')
        rule_id = self.make_rule()
        self.connection.issues_enabled = False
        self.db.session.commit()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])
        self.assertEqual(self.rule(rule_id).last_run_summary['projects_without_destination'],
                         {'connection_issues_off': 1})

    def test_the_queue_cap_counts_an_automatic_projects_backlog_on_its_connection(self):
        from services import issue_rule_service as rules
        self.make_finding('one')
        self.make_finding('two')
        self.make_rule()
        self.run_rules()
        self.db.session.expire_all()
        self.assertEqual(rules.waiting_creations_per_connection(self.db.session), {self.connection.id: 2})

    def test_a_switch_turned_off_after_staging_settles_the_creation_with_the_reason(self):
        finding = self.make_finding('SQLi in login')
        rule_id = self.make_rule()
        self.run_rules()
        self.auto(False)
        self.deliver_recording()
        self.assertEqual(self.tracker.calls, [])
        self.assertEqual(self.decisions(rule_id), [(finding, 'skipped', 'no_binding')])

    def test_a_target_changed_after_staging_is_settled_as_target_changed(self):
        finding = self.make_finding('SQLi in login')
        rule_id = self.make_rule()
        self.run_rules()
        self.address('https://gitlab.example.com/grp/moved')
        self.deliver_recording()
        self.assertEqual(self.tracker.calls, [], 'the obligation names the old path: no request')
        self.assertEqual(self.decisions(rule_id), [(finding, 'skipped', 'target_changed')])


class BindingOnlyTest(AutoCase):

    def test_a_resolved_target_is_accepted_and_a_bare_path_is_refused(self):
        from services.issue_creation_service import binding_only
        accepted = binding_only(self.decision('grp/app'))
        self.assertTrue(accepted.allowed)
        self.assertEqual(accepted.connection_id, self.connection.id)
        bare = binding_only(self.decision('bare/path'))
        self.assertFalse(bare.allowed)

    def test_the_legacy_bridge_is_still_refused_and_says_why(self):
        from models.dashboard import ProjectMapping
        from services.issue_creation_service import binding_only, refusal_of
        from services.issue_target_service import REFUSED_UNBOUND
        self.address(None)
        self.db.session.add(ProjectMapping(product_name='intg02c-project', gitlab_path='map/path'))
        self.db.session.commit()
        legacy = self.decision('map/path')
        self.assertTrue(legacy.allowed, "a person's own creation keeps the bridge")
        refused = binding_only(legacy)
        self.assertEqual((refused.allowed, refused.reason, refused.problem), (False, REFUSED_UNBOUND,
                                                                            'no_repository_address'))
        failure = refusal_of(refused)
        self.assertEqual(failure.error_class, 'target_refused')
        self.assertIn("None of this project's environments has a repository address.", str(failure))

    def test_switch_off_a_rule_creation_is_refused_with_the_switch_as_the_reason(self):
        from services.issue_creation_service import binding_only, refusal_of
        self.auto(False)
        refused = binding_only(self.decision('grp/app'))
        self.assertFalse(refused.allowed)
        self.assertIn('Automatic targets are off', str(refusal_of(refused)))


class LinksStayTest(AutoCase):

    def test_changing_the_address_moves_the_next_issue_and_no_existing_link(self):
        from models.dashboard import IssueLink
        old = self.make_finding('old')
        link_id = self.link(old, project_ref='grp/app')
        self.db.session.get(IssueLink, link_id).connection_id = self.connection.id
        self.db.session.commit()
        self.address('https://gitlab.example.com/grp/moved')
        new = self.make_finding('new')
        self.make_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [new], 'the finding with an issue is left alone')
        self.deliver_recording()
        self.assertEqual(self.tracker.calls[0][:2], ('create_issue', 'grp/moved'))
        self.db.session.expire_all()
        kept = self.db.session.get(IssueLink, link_id)
        self.assertEqual((kept.tracker_project_ref, kept.connection_id), ('grp/app', self.connection.id))


if __name__ == '__main__':
    unittest.main()
