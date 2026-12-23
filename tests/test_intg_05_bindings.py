"""INTG-05 part A: the tracker binding's model and service (services/issue_binding_service.py).

- One binding per Project (D1); the issue target is the binding, else the bridge (INTG-02 part C's interim rule);
  a disabled binding offers nothing, and the bridge does not come back under it.
- Who may bind (K11): admin, sec_admin and the Project's owners; not a maintainer, not a developer.
- Validation at save time (D4): a missing project, Issues turned off and a refused account block the save; no answer,
  a rate limit and a rejected credential save with a warning. GitLab is asked through the connection's own HTTP layer,
  never through the legacy settings. Every write leaves an audit row; no credential reaches one.
- Where a bound Project's issues go (INTG-05 A with INTG-03 C2): through the binding's connection, read again at
  creation; the link names it. The bridge's targets keep C2's environment-host rule; a link from before keeps its own.
- Converting a project mapping (D2, D20): only with a saved connection for the legacy GitLab host, not for a deleted
  project or a project already bound; the mapping row stays.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.recorder import Answer  # noqa: E402
from tests.intg02c_support import PROJECT  # noqa: E402
from tests.intg05_support import (CONNECTION_TOKEN, PROJECT_API_PATH, BindingCase,  # noqa: E402
                                  gitlab_project)

LEGACY_HOST = 'gitlab.example.com'      # BindingCase's GITLAB_URL host, and its saved connection's
OTHER_HOST = 'gitlab.other.example'
THIRD_HOST = 'gitlab.third.example'
ISSUES_PATH = PROJECT_API_PATH + '/issues'


def _issue(iid, host, path=PROJECT):
    return {'iid': iid, 'id': 5000 + iid, 'project_id': 9, 'state': 'opened',
            'web_url': f'https://{host}/{path}/-/issues/{iid}'}


class ModelTest(BindingCase):

    def test_one_binding_per_project(self):
        from sqlalchemy.exc import IntegrityError
        self.bind()
        with self.assertRaises(IntegrityError):
            self.bind('grp/other')
        self.db.session.rollback()

    def test_a_connection_with_a_binding_cannot_be_deleted_under_it(self):
        from sqlalchemy.exc import IntegrityError
        self.bind()
        self.db.session.delete(self.connection)
        with self.assertRaises(IntegrityError):
            self.db.session.commit()
        self.db.session.rollback()


class WhoMayBindTest(BindingCase):

    def test_the_matrix(self):
        from services.issue_binding_service import may_bind
        decided = {who: may_bind(user, self.project_id) for who, user in self.people.items()}
        self.assertEqual(decided, {'admin': True, 'sec_admin': True, 'owner': True, 'maintainer': False,
                                   'developer': False})
        self.assertFalse(may_bind(None, self.project_id))
        self.assertFalse(may_bind(self.people['owner'], None))


class TargetOrderTest(BindingCase):

    def test_the_binding_comes_before_the_bridge(self):
        from models.dashboard import ProjectMapping
        from services.issue_target_service import check_target, form_targets
        self.db.session.add(ProjectMapping(product_name='intg02c-project', gitlab_path='grp/mapped'))
        self.db.session.commit()
        developer = self.people['developer']
        # No binding: the bridge (mapping, then the environment's address).
        self.assertEqual(form_targets(developer, self.project_id, ['gitlab'])['state'], 'legacy')
        self.assertEqual(check_target(developer, self.project_id, 'gitlab', 'grp/mapped').reason, 'bound')
        # A binding: its target only, the bridge's are refused.
        self.bind('grp/bound')
        offered = form_targets(developer, self.project_id, ['gitlab'])
        self.assertEqual((offered['state'], offered['target'].ref, offered['legacy']), ('binding', 'grp/bound', []))
        self.assertEqual(check_target(developer, self.project_id, 'gitlab', 'GRP/bound/').reason, 'binding')
        self.assertEqual(check_target(developer, self.project_id, 'gitlab', PROJECT).reason, 'unbound')
        self.assertEqual(check_target(developer, self.project_id, 'github', 'grp/bound').reason, 'unbound')
        # Nobody types another target any more, an administrator included (K16 a).
        self.assertFalse(check_target(self.admin, self.project_id, 'gitlab', 'grp/mapped').allowed)

    def test_a_disabled_binding_offers_nothing_and_the_bridge_does_not_return(self):
        from services.issue_target_service import check_target, form_targets
        self.bind(enabled=False)
        offered = form_targets(self.people['owner'], self.project_id, ['gitlab'])
        self.assertEqual((offered['state'], offered['target'], offered['legacy']), ('disabled', None, []))
        self.assertEqual(check_target(self.admin, self.project_id, 'gitlab', PROJECT).reason, 'disabled')

    def test_a_connection_turned_off_offers_nothing(self):
        from services.issue_target_service import check_target
        self.bind()
        self.connection.issues_enabled = False
        self.db.session.commit()
        self.assertEqual(check_target(self.admin, self.project_id, 'gitlab', PROJECT).reason, 'disabled')

    def test_a_binding_on_a_second_connection_is_offered(self):
        # Since INTG-03 C2 the tracker takes its connection: a binding on any GitLab connection opens issues.
        from services.issue_target_service import check_target, form_targets
        other = self.make_connection(name='Other GitLab', host=OTHER_HOST)
        self.bind(connection=other)
        offered = form_targets(self.admin, self.project_id, ['gitlab'])
        self.assertEqual((offered['state'], offered['target'].connection.id), ('binding', other.id))
        self.assertEqual(check_target(self.admin, self.project_id, 'gitlab', PROJECT).reason, 'binding')

    def test_the_bulk_default(self):
        from services.issue_binding_service import default_target
        self.assertEqual((default_target(self.project_id).ref, default_target(self.project_id).source),
                         (PROJECT, 'legacy'))
        self.bind('grp/bound')
        self.assertEqual(default_target(self.project_id).ref, 'grp/bound')
        self.binding().enabled = False
        self.db.session.commit()
        self.assertIsNone(default_target(self.project_id))


class ValidationTest(BindingCase):

    def save(self, ref=PROJECT, **kwargs):
        from services.issue_binding_service import save_binding
        from utils.audit import human_actor
        return save_binding(self.project_id, self.connection.id, ref, actor=human_actor(self.people['owner']),
                            **kwargs)

    def test_a_good_target_is_saved_with_its_id_and_name_and_audited(self):
        self.answer_project(gitlab_project())
        binding, validation, created = self.save()
        self.assertTrue(created and validation.ok)
        (call,) = self.rec.calls
        self.assertEqual((call.method, call.host, call.path), ('GET', 'gitlab.example.com', PROJECT_API_PATH))
        # The connection's own credential, in the header its kind names; not the legacy GITLAB_API_TOKEN.
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', CONNECTION_TOKEN))
        row = self.binding()
        self.assertEqual((row.target_ref, row.target_external_id, row.target_name, row.enabled),
                         (PROJECT, '4187', 'Grp / App', True))
        self.assertIsNotNone(row.last_validated_at)
        self.assertIsNone(row.last_validation_error_class)
        ((action, detail),) = self.binding_audits()
        self.assertEqual(action, 'issue_binding_create')
        self.assertIn('validation ok', detail)
        self.assertNotIn(CONNECTION_TOKEN, detail)

    def test_definite_refusals_block_the_save(self):
        from services.issue_binding_service import BindingRefused
        for answer, reason in ((Answer(404, {'message': '404 Project Not Found'}), 'target_missing'),
                               (gitlab_project(issues=False), 'issues_disabled'),
                               (Answer(403, {'message': '403 Forbidden'}), 'forbidden'),
                               (Answer(200, '<html>login</html>'), 'not_the_api')):
            self.answer_project(answer)
            with self.assertRaises(BindingRefused) as caught:
                self.save()
            self.assertEqual(caught.exception.validation.reason, reason)
            self.db.session.rollback()
        self.assertIsNone(self.binding())
        self.assertEqual(self.binding_audits(), [])

    def test_a_tracker_that_could_not_be_asked_saves_with_a_warning(self):
        for answer, error_class in ((Answer(503, {'message': 'down'}), 'transient'),
                                    (Answer(401, {'message': '401 Unauthorized'}), 'auth'),
                                    (Answer(429, {'message': 'slow'}), 'rate_limited')):
            self.answer_project(answer)
            _binding, validation, _created = self.save()
            self.assertFalse(validation.ok)
            self.assertEqual(self.binding().last_validation_error_class, error_class)
            self.assertNotIn('down', self.binding().last_validation_error or '')
        self.assertEqual([a for a, _d in self.binding_audits()],
                         ['issue_binding_create', 'issue_binding_update', 'issue_binding_update'])

    def test_below_reporter_is_a_warning(self):
        self.answer_project(gitlab_project(access=10))
        _binding, validation, _created = self.save()
        self.assertTrue(validation.ok)
        self.assertEqual(validation.warnings, ('low_access',))

    def test_a_malformed_target_is_refused_before_anything_is_asked(self):
        from services.issue_binding_service import BindingInputError
        for ref in ('app', 'grp/../app', 'grp/ap p', 'https://gitlab.example.com/grp/app', ''):
            with self.assertRaises(BindingInputError):
                self.save(ref)
        self.assertEqual(self.rec.calls, [])

    def test_a_connection_that_cannot_take_issues_is_refused(self):
        from services.issue_binding_service import BindingInputError, save_binding
        off = self.make_connection(name='Off', host='gitlab.off.example', enabled=False)
        no_issues = self.make_connection(name='No issues', host='gitlab.noissues.example', issues=False)
        # INTG-05 part B: a GitHub connection with Issues on can be bound (tests/test_intg_05_github_issues.py); one
        # with Issues off cannot, like any other.
        github = self.make_connection(name='GitHub', host='github.com', provider='github', edition='cloud',
                                      auth_kind='pat', issues=False)
        for connection in (off, no_issues, github):
            with self.assertRaises(BindingInputError):
                save_binding(self.project_id, connection.id, PROJECT, actor=None)
        self.assertEqual(self.rec.calls, [])

    def test_validate_and_delete_are_audited(self):
        from services.issue_binding_service import delete_binding, validate_saved
        self.answer_project(gitlab_project(), Answer(404, {'message': 'gone'}))
        binding, _v, _c = self.save()
        validation = validate_saved(binding, actor=None)
        self.assertEqual(validation.reason, 'target_missing')
        self.assertEqual(self.binding().last_validation_error_class, 'target_missing')
        self.assertTrue(delete_binding(self.project_id, actor=None))
        self.assertIsNone(self.binding())
        self.assertFalse(delete_binding(self.project_id, actor=None))
        self.assertEqual([a for a, _d in self.binding_audits()],
                         ['issue_binding_create', 'issue_binding_validate', 'issue_binding_delete'])


class BindingConnectionTest(BindingCase):
    """INTG-05 part A with INTG-03 part C2: a bound Project's new issues go through the binding's connection, read on
    the server when the issue is created, and the link names it (`issue_link.connection_id`). The binding wins over
    C2's environment-host derivation, which stays for the bridge's targets. A disabled binding, or its connection
    disabled or with Issues off, is refused at creation; a link from before keeps its own connection (NULL: the
    legacy rule). GitLab is recorded at `Session.send`; nothing leaves the process."""

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.other = self.make_connection(name='Other GitLab', host=OTHER_HOST)

    def create(self, finding_id, ref=PROJECT):
        from services.issue_creation_service import create_issue_for_finding
        return create_issue_for_finding(finding_id, ref, 'gitlab')

    def project_with_finding(self, name, title):
        """Another Project (environment on the legacy host, as BindingCase's) with one finding."""
        from datetime import date
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        portfolio = NativeProduct(name=f'{name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='env', product_id=project.id, source_code_management_uri=self.ENV_REPOSITORY)
        tool = NativeScanTool(name=f'{name} tool')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title=title, severity='High', date=date.today(), active=True,
                                verified=False)
        self.db.session.add(finding)
        self.db.session.commit()
        return project.id, finding.id

    def bind_project(self, project_id, connection, ref=PROJECT):
        from models.native import NativeIssueTrackerBinding
        self.db.session.add(NativeIssueTrackerBinding(project_id=project_id, connection_id=connection.id,
                                                      target_ref=ref, enabled=True))
        self.db.session.commit()

    def deliver(self):
        from services.issue_delivery_service import deliver_issue_obligations
        from tests.intg02c_support import NoSleepPacer
        return deliver_issue_obligations(self.app, pacer=NoSleepPacer(), owner='w1')

    def test_a_binding_on_a_second_connection_opens_the_issue_there(self):
        from services.issue_creation_service import CREATED
        self.bind(connection=self.other)
        fid = self.finding()
        self.rec.on('POST', ISSUES_PATH, Answer(201, _issue(3, OTHER_HOST)))
        self.assertEqual(self.create(fid).status, CREATED)
        (call,) = self.rec.calls
        self.assertEqual(call.host, OTHER_HOST)
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', CONNECTION_TOKEN))
        link = self.link_of(fid)
        self.assertEqual((link.connection_id, link.issue_number, link.tracker_project_ref),
                         (self.other.id, '3', PROJECT))

    def test_the_single_form_takes_the_connection_from_the_binding_not_the_form(self):
        self.bind(connection=self.other)
        fid = self.finding()
        self.rec.on('POST', ISSUES_PATH, Answer(201, _issue(4, OTHER_HOST)))
        client = self.client_for(self.people['developer'])
        client.post(f'/finding/{fid}/issue', data={
            'issue_target': f'gitlab::{PROJECT}', 'title': 'T', 'description': 'B',
            'connection_id': str(self.connection.id), 'binding_connection_id': str(self.connection.id)})
        (call,) = self.rec.calls
        self.assertEqual(call.host, OTHER_HOST)
        self.assertEqual(self.link_of(fid).connection_id, self.other.id)
        self.assertEqual(self.flashes(client)[0][0], 'success')

    def test_the_binding_wins_over_the_environment_s_host(self):
        # BindingCase's environment is a repository on the legacy host's saved connection: C2's derivation picks that.
        from unittest.mock import patch
        from services.issue_tracker import registry
        self.bind(connection=self.other)
        fid = self.finding()
        self.rec.on('POST', ISSUES_PATH, Answer(201, _issue(5, OTHER_HOST)))
        with patch.object(registry, 'connection_id_for_target', wraps=registry.connection_id_for_target) as derive:
            self.create(fid)
        derive.assert_not_called()
        self.assertEqual(self.link_of(fid).connection_id, self.other.id)

    def test_a_legacy_bridge_target_still_goes_through_the_environment_s_host(self):
        from unittest.mock import patch
        from services.issue_creation_service import CREATED
        from services.issue_tracker import registry
        fid = self.finding()
        self.rec.on('POST', ISSUES_PATH, Answer(201, _issue(6, LEGACY_HOST)))
        with patch.object(registry, 'connection_id_for_target', wraps=registry.connection_id_for_target) as derive:
            self.assertEqual(self.create(fid).status, CREATED)
        derive.assert_called_once_with('gitlab', self.project_id, PROJECT)
        (call,) = self.rec.calls
        self.assertEqual(call.host, LEGACY_HOST)
        self.assertEqual(self.link_of(fid).connection_id, self.connection.id)

    def test_bulk_creation_for_two_projects_bound_to_two_connections(self):
        import json
        third = self.make_connection(name='Third GitLab', host=THIRD_HOST)
        self.bind(connection=self.other)
        first = self.finding('first')
        second_project, second = self.project_with_finding('second-project', 'second')
        self.bind_project(second_project, third)
        numbers = {OTHER_HOST: 7, THIRD_HOST: 8}
        self.rec.on('POST', ISSUES_PATH, lambda call: Answer(201, _issue(numbers[call.host], call.host)),
                    lambda call: Answer(201, _issue(numbers[call.host], call.host)))
        client = self.client_for(self.admin)
        client.post('/projects/bulk', data={'action': 'create_issue', 'finding_ids': json.dumps([first, second]),
                                            'project_id': str(self.project_id)})
        self.deliver()
        self.assertEqual(sorted((call.json['title'], call.host) for call in self.rec.calls),
                         [('first', OTHER_HOST), ('second', THIRD_HOST)])
        self.assertEqual([(self.link_of(fid).connection_id, self.link_of(fid).issue_number) for fid in (first, second)],
                         [(self.other.id, '7'), (third.id, '8')])

    def test_a_disabled_binding_s_project_is_offered_nothing_and_refused_at_creation(self):
        from services.issue_binding_service import default_target
        from services.issue_creation_service import FAILED
        from services.issue_target_service import form_targets
        from services.issue_tracker.errors import error_class_of
        binding = self.bind(connection=self.other)
        for row, column in ((binding, 'enabled'), (self.other, 'enabled'), (self.other, 'issues_enabled')):
            setattr(row, column, False)
            self.db.session.commit()
            fid = self.finding(f'{type(row).__name__} {column}')
            offered = form_targets(self.people['owner'], self.project_id, ['gitlab'])
            self.assertEqual((offered['state'], offered['target'], offered['legacy']), ('disabled', None, []))
            self.assertIsNone(default_target(self.project_id))
            outcome = self.create(fid)
            self.assertEqual((outcome.status, error_class_of(outcome.error)), (FAILED, 'target_refused'), column)
            self.assertIsNone(self.link_of(fid))
            setattr(row, column, True)
            self.db.session.commit()
        self.assertEqual(self.rec.calls, [])

    def test_a_target_other_than_the_binding_s_is_refused_at_creation(self):
        from services.issue_creation_service import FAILED
        from services.issue_tracker.errors import error_class_of
        self.bind('grp/bound', connection=self.other)
        fid = self.finding()
        outcome = self.create(fid, PROJECT)
        self.assertEqual((outcome.status, error_class_of(outcome.error)), (FAILED, 'target_refused'))
        self.assertIsNone(self.link_of(fid))
        self.assertEqual(self.rec.calls, [])

    def test_a_queued_creation_reads_the_binding_again_when_it_is_delivered(self):
        from models.native import NativeLifecycleOutbox
        from services.issue_delivery_service import DESTINATION, EVENT_CREATE, stage_issue_creations
        binding = self.bind(connection=self.other)
        fid = self.finding()
        stage_issue_creations(self.db.session, [fid], PROJECT, 'gitlab', '', actor=None)
        self.db.session.commit()
        binding.enabled = False
        self.db.session.commit()
        self.deliver()
        (row,) = self.rows(destination=DESTINATION, event_type=EVENT_CREATE)
        self.assertEqual(row.status, NativeLifecycleOutbox.STATUS_DEAD_LETTER)
        self.assertIn('target_refused', row.last_error)
        self.assertIsNone(self.link_of(fid))
        self.assertEqual(self.rec.calls, [])

    def test_a_link_without_a_connection_keeps_syncing_by_the_legacy_rule(self):
        from services.issue_sync_service import SYNC_CLOSED, sync_single_finding
        self.bind(connection=self.other)
        fid = self.finding(mitigated=True)
        self.link(fid, number='7')
        self.rec.on('PUT', ISSUES_PATH + '/7', Answer(200, dict(_issue(7, LEGACY_HOST), state='closed')))
        self.rec.on('POST', ISSUES_PATH + '/7/notes', Answer(201, {'id': 1}))
        self.assertEqual(sync_single_finding(self.app, fid), SYNC_CLOSED)
        self.assertEqual([(call.method, call.host) for call in self.rec.calls],
                         [('PUT', LEGACY_HOST), ('POST', LEGACY_HOST)])
        link = self.link_of(fid)
        self.assertEqual((link.connection_id, link.status, link.tracker_project_ref), (None, 'closed', PROJECT))


class ConvertMappingTest(BindingCase):

    def mapping(self, name='intg02c-project', path='grp/mapped'):
        from models.dashboard import ProjectMapping
        row = ProjectMapping(product_name=name, gitlab_path=path)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def test_a_mapping_becomes_the_binding_and_stays(self):
        from models.dashboard import ProjectMapping
        from services.issue_binding_service import convert_mapping
        mapping = self.mapping()
        self.rec.on('GET', '/api/v4/projects/grp%2Fmapped', gitlab_project(name='Grp / Mapped'))
        _binding, validation, created = convert_mapping(mapping, actor=None)
        self.assertTrue(validation.ok and created)
        row = self.binding()
        self.assertEqual((row.connection_id, row.target_ref), (self.connection.id, 'grp/mapped'))
        self.assertIsNotNone(self.db.session.get(ProjectMapping, mapping.id))
        ((action, detail),) = self.binding_audits()
        self.assertEqual(action, 'issue_binding_create')
        self.assertIn(f'converted from project_mapping #{mapping.id}', detail)

    def test_what_cannot_be_converted(self):
        from services.issue_binding_service import mapping_candidate
        gone = self.mapping('no-such-project', 'grp/gone')
        self.assertEqual(mapping_candidate(gone).reason, 'no_project')
        mapping = self.mapping()
        self.assertIsNone(mapping_candidate(mapping).reason)
        self.bind()
        self.assertEqual(mapping_candidate(mapping).reason, 'already_bound')
        self.db.session.delete(self.binding())
        self.db.session.commit()
        self.connection.host = 'gitlab.elsewhere.example'
        self.db.session.commit()
        self.assertEqual(mapping_candidate(mapping).reason, 'no_connection')

    def test_convert_all(self):
        from services.issue_binding_service import convert_all_mappings
        self.mapping()
        self.mapping('no-such-project', 'grp/gone')
        self.rec.on('GET', '/api/v4/projects/grp%2Fmapped', Answer(503, {'message': 'down'}))
        summary = convert_all_mappings(actor=None)
        self.assertEqual(summary, {'converted': 1, 'warned': 1, 'refused': 0, 'skipped': 1, 'left': 0})
        self.assertEqual(self.binding().target_ref, 'grp/mapped')


if __name__ == '__main__':
    unittest.main()
