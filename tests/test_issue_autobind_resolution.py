"""ISSUE-AUTOBIND-01 part A: `issue_target_service.resolve_target` and the readers that follow it (plan §3, §4).

- The automatic target: a Project whose environment has a repository address on a host served by a saved GitLab
  connection with Issues on resolves to that connection and the repository path. Issues off, a disabled connection, the
  legacy virtual connection, a foreign host, a port that is not the connection's, an address without a path, other
  providers and two different repositories each have their own problem code; `.git`, case and slashes are cleaned.
- The switch gates layer 4 only: off, the page's resolution still computes the target (`switched_off`) and no reader that
  acts takes it. A Project row always wins, and a disabled one stops the resolution.
- `creation_decision`, `check_target`, `default_target`, `form_targets` and `creation_blockers` follow the resolution,
  and the statement count does not grow with the number of Projects.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import sql_counter  # noqa: E402
from tests.issue_autobind_support import ADDRESS, AutoCase  # noqa: E402


class AddressToTargetTest(AutoCase):

    def test_a_saved_gitlab_connection_with_issues_on_resolves_to_its_repository(self):
        resolved = self.resolved()
        self.assertEqual(resolved.layer, 'automatic')
        self.assertIsNone(resolved.problem)
        target = resolved.offered()
        self.assertEqual((target.tracker_type, target.ref, target.source), ('gitlab', 'grp/app', 'automatic'))
        self.assertEqual(target.connection.id, self.connection.id)
        self.assertIsNone(target.binding, 'nothing is stored for an automatic target')
        self.assertEqual(resolved.address, ADDRESS)
        self.assertIsNone(self.binding(), 'resolving writes no binding row')

    def test_git_suffix_case_of_the_host_and_outer_slashes_are_cleaned_and_the_path_case_is_kept(self):
        self.address('https://GITLAB.example.com/Grp/Sub/App.git/')
        target = self.resolved().offered()
        self.assertEqual(target.ref, 'Grp/Sub/App')
        self.assertEqual(target.connection.id, self.connection.id)

    def test_issues_off_for_the_connection(self):
        self.connection.issues_enabled = False
        self.db.session.commit()
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem), ('none', 'connection_issues_off'))
        self.assertIsNone(resolved.offered())

    def test_a_disabled_connection(self):
        self.connection.enabled = False
        self.db.session.commit()
        self.assertEqual(self.resolved().problem, 'connection_disabled')

    def test_the_legacy_virtual_connection_is_not_a_source(self):
        # The legacy GITLAB_URL setting serves this host too; once the saved row is gone only the virtual one does.
        self.db.session.delete(self.connection)
        self.db.session.commit()
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem), ('none', 'host_without_connection'))

    def test_a_host_no_connection_serves(self):
        self.address('https://elsewhere.example.org/grp/app')
        self.assertEqual(self.resolved().problem, 'host_without_connection')

    def test_a_port_that_is_not_the_connections(self):
        self.address('https://gitlab.example.com:8443/grp/app')
        self.assertEqual(self.resolved().problem, 'host_without_connection')
        self.address('https://gitlab.example.com:443/grp/app')
        self.assertEqual(self.resolved().layer, 'automatic', "the connection's own port is the same service")

    def test_no_address_and_an_address_without_a_path(self):
        self.address(None)
        self.assertEqual(self.resolved().problem, 'no_repository_address')
        self.address('https://gitlab.example.com/')
        self.assertEqual(self.resolved().problem, 'address_not_a_target')
        self.address('ssh://git@gitlab.example.com/grp/app.git')
        self.assertEqual(self.resolved().problem, 'address_not_a_target')

    def test_another_provider_is_not_automatic_yet(self):
        self.make_connection(name='Cloud GitHub', host='github.com', provider='github', edition='cloud')
        self.address('https://github.com/acme/widget')
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem), ('none', 'provider_not_automatic'))

    def test_two_different_repositories_are_ambiguous_and_the_same_one_twice_is_not(self):
        self.add_environment('https://gitlab.example.com/grp/other')
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem), ('none', 'ambiguous_addresses'))
        self.assertEqual(len(resolved.candidates), 2)
        from models.native import NativeEnvironment
        self.db.session.query(NativeEnvironment).filter_by(name='second').delete()
        self.db.session.commit()
        self.add_environment('HTTPS://gitlab.example.com/GRP/APP.git', name='same repository')
        again = self.resolved()
        self.assertEqual((again.layer, again.problem), ('automatic', None))
        self.assertEqual(again.offered().ref, 'grp/app', 'the first address names the target')

    def test_one_address_with_a_problem_does_not_hide_one_that_resolves(self):
        self.add_environment('https://elsewhere.example.org/x/y')
        self.assertEqual(self.resolved().offered().ref, 'grp/app')


class SwitchAndPrecedenceTest(AutoCase):

    def test_switch_off_the_page_still_computes_the_target_and_no_reader_that_acts_takes_it(self):
        self.auto(False)
        shown = self.resolved()
        self.assertEqual((shown.layer, shown.problem), ('automatic', 'switched_off'))
        self.assertEqual(shown.target.ref, 'grp/app')
        self.assertIsNone(shown.offered())
        acting = self.resolved(preview=False)
        self.assertEqual((acting.layer, acting.problem, acting.target), ('none', 'switched_off', None))

    def test_switch_off_creation_decision_is_the_legacy_bridge_as_before(self):
        from services.issue_target_service import ALLOWED_LEGACY, creation_decision
        self.auto(False)
        decision = creation_decision(self.project_id, 'gitlab', 'grp/app')
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason, ALLOWED_LEGACY)
        self.assertEqual(decision.problem, 'switched_off')

    def test_switch_on_creation_decision_names_the_connection(self):
        from services.issue_target_service import ALLOWED_RESOLVED
        decision = self.decision('grp/app')
        self.assertTrue(decision.allowed)
        self.assertEqual((decision.reason, decision.layer, decision.connection_id),
                         (ALLOWED_RESOLVED, 'automatic', self.connection.id))
        self.assertEqual(decision.bound, ('grp/app',))

    def test_the_resolved_target_is_the_only_one(self):
        from services.issue_target_service import REFUSED_UNBOUND
        other = self.decision('somewhere/else')
        self.assertEqual((other.allowed, other.reason), (False, REFUSED_UNBOUND))
        github = self.decision('grp/app', tracker_type='github')
        self.assertFalse(github.allowed)

    def test_a_project_row_wins_over_the_repository(self):
        from services.issue_target_service import ALLOWED_BINDING, REFUSED_UNBOUND
        self.bind('chosen/here')
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.offered().ref, resolved.offered().source),
                         ('project', 'chosen/here', 'binding'))
        self.assertEqual(self.decision('chosen/here').reason, ALLOWED_BINDING)
        self.assertEqual(self.decision('grp/app').reason, REFUSED_UNBOUND)

    def test_a_disabled_project_row_stops_the_resolution(self):
        from services.issue_target_service import REFUSED_DISABLED
        self.bind(enabled=False)
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem), ('project', 'disabled'))
        self.assertIsNone(resolved.offered())
        decision = self.decision('grp/app')
        self.assertEqual((decision.allowed, decision.reason), (False, REFUSED_DISABLED))

    def test_a_project_row_whose_connection_has_issues_off_stops_it_too(self):
        self.bind()
        self.connection.issues_enabled = False
        self.db.session.commit()
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem), ('project', 'disabled'))


class ReadersTest(AutoCase):

    def test_check_target_default_target_and_the_issue_form_read_the_resolution(self):
        from services import issue_binding_service as bindings
        from services.issue_target_service import ALLOWED_RESOLVED, check_target, form_targets
        self.db.session.expire_all()
        self.assertEqual(check_target(None, self.project_id, 'gitlab', 'grp/app').reason, ALLOWED_RESOLVED)
        self.assertFalse(check_target(None, self.project_id, 'gitlab', 'x/y').allowed)
        target = bindings.default_target(self.project_id)
        self.assertEqual((target.ref, target.source, target.connection.id), ('grp/app', 'automatic',
                                                                            self.connection.id))
        form = form_targets(self.user('owner'), self.project_id, ['gitlab'])
        self.assertEqual((form['state'], form['layer'], form['target'].ref, form['binding'], form['legacy']),
                         ('binding', 'automatic', 'grp/app', None, []))
        self.assertTrue(form['may_bind'])

    def test_switch_off_the_issue_form_keeps_its_legacy_state(self):
        from services import issue_binding_service as bindings
        from services.issue_target_service import form_targets
        self.auto(False)
        form = form_targets(self.user('owner'), self.project_id, ['gitlab'])
        self.assertEqual((form['state'], form['target'], form['layer']), ('legacy', None, 'none'))
        self.assertEqual([x.ref for x in form['legacy']], ['grp/app'], "the bridge's own rule, unchanged")
        self.assertEqual(bindings.default_target(self.project_id).source, 'legacy')

    def test_creation_blockers(self):
        from services.issue_target_service import BLOCKED_MISSING_GITLAB_TOKEN, creation_blockers
        no_address = self.other_project('no-address', 'https://elsewhere.example.org/a/b')
        with_row = self.other_project('with-row', 'https://elsewhere.example.org/c/d')
        self.db.session.add(self.make_binding_row(with_row))
        self.db.session.commit()
        from unittest.mock import patch
        with patch('utils.auth.get_gitlab_token', return_value=''):
            blockers = creation_blockers([self.project_id, no_address, with_row])
        self.assertIsNone(blockers[self.project_id], 'the repository gives a target')
        self.assertEqual(blockers[no_address], BLOCKED_MISSING_GITLAB_TOKEN)
        self.assertIsNone(blockers[with_row])

    def make_binding_row(self, project_id):
        from models.native import NativeIssueTrackerBinding
        return NativeIssueTrackerBinding(project_id=project_id, connection_id=self.connection.id,
                                         target_ref='row/target', enabled=True)

    def test_the_number_of_statements_does_not_grow_with_the_number_of_projects(self):
        from services import issue_target_service as targets
        extra = [self.other_project(f'p{n}', f'https://gitlab.example.com/grp/p{n}') for n in range(4)]
        targets.resolve_targets([self.project_id])          # warm the settings cache

        def count(ids):
            self.db.session.expire_all()
            with sql_counter.statements(self.db.engine) as seen:
                result = targets.resolve_targets(ids)
            return len(seen), result
        one, _ = count([self.project_id])
        many, result = count([self.project_id] + extra)
        self.assertEqual(one, many)
        self.assertEqual({r.offered().ref for r in result.values()},
                         {'grp/app'} | {f'grp/p{n}' for n in range(4)})

    def test_existing_links_keep_their_connection_when_the_address_changes(self):
        finding = self.make_finding('old')
        link_id = self.link(finding, project_ref='grp/app')
        from models.dashboard import IssueLink
        self.db.session.get(IssueLink, link_id).connection_id = self.connection.id
        self.db.session.commit()
        self.address('https://gitlab.example.com/grp/moved')
        self.assertEqual(self.resolved().offered().ref, 'grp/moved')
        self.db.session.expire_all()
        kept = self.db.session.get(IssueLink, link_id)
        self.assertEqual((kept.tracker_project_ref, kept.connection_id), ('grp/app', self.connection.id))


if __name__ == '__main__':
    unittest.main()
