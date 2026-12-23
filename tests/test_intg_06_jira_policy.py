"""INTG-06 part A1: the Jira workflow policy as a service, the reference issue's dry run, and the adapter's close and
reopen through the engine (plan §3.2-§3.4, D6-D9, D14, D18; K19 a, K20 a).

With a database (`PartCCase`) and the Jira Cloud-shaped server (`tests/integrations/fake_jira.py`; K2 a, no real Jira):

- `save_jira_policy` validates the policy, keeps it under `state_names['jira']` (other keys stay), and audits the write
  in the same transaction; a refused policy writes nothing; `jira_policy_for` reads it back by connection, key and the link's own Project.
- The dry run (`check_workflow`, and `validate_target` when the policy names a reference issue) reads the reference
  issue and its transitions and posts nothing: the close and reopen paths, the fields they fill, what cannot be filled,
  a transition hidden by a condition, a reference issue that is missing, or in another project (refused, SEC-082b L11).
- The sync closes with `resolution` from the close reason and the policy's fields, walks several steps when the policy
  says so (audited "via ..."), reopens and clears a resolution the workflow kept.
- A field nothing fills is a dead letter on the first attempt, and the drift sweep leaves that link alone for three
  hours.
- `JIRA_CLOSE_TRANSITION_ID` is read nowhere.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_intg_05_jira_cloud import _BoundCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
POLICY = {'close': {'mode': 'transition', 'transition_id': '51', 'transition_name': 'Resolve'},
          'resolutions': {'false_p': "Won't Do"},
          'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}},
          'multi_step': False, 'reference_issue': 'SAFE-1'}


class _WorkflowCase(_BoundCase):
    """`SEC` (simple), `SAFE` (Done requires `resolution`), `REQ` (also a required custom field), `REV` (To Do ->
    In Review -> Done), `HID` (Done hidden by a condition) on one saved Jira Cloud connection."""

    def setUp(self):
        super().setUp()
        self.server.add_project('SAFE', workflow='resolution')
        self.server.add_project('REQ', workflow='required_field')
        self.server.add_project('REV', workflow='review')
        self.server.add_project('HID', workflow='hidden')

    def bind(self, target='SAFE', policy=None, state_names=None):
        from models.native import NativeIssueTrackerBinding
        state = dict(state_names or {})
        if policy is not None:
            state['jira'] = policy
        binding = NativeIssueTrackerBinding(project_id=self.project_id, connection_id=self.jira.id, target_ref=target,
                                            enabled=True, issue_type_id='10004', issue_type='Bug',
                                            state_names=state or None)
        self.db.session.add(binding)
        self.db.session.commit()
        return binding

    def binding_audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return (self.db.session.query(AuditLog).filter(AuditLog.target_type == 'issue_tracker_binding')
                .order_by(AuditLog.id).all())

    def jira_link(self, finding_id, key, project='SAFE', status='opened'):
        from models.dashboard import IssueLink
        self.db.session.add(IssueLink(finding_id=finding_id, tracker_type='jira', issue_number=key,
                                      tracker_project_ref=project, status=status, link_state='linked',
                                      connection_id=self.jira.id, issue_url=f'{self.server.url}/browse/{key}',
                                      closed_at=datetime.now(timezone.utc) if status == 'closed' else None))
        self.db.session.commit()

    def writes(self):
        return [(seen.method, seen.path) for seen in self.server.seen if seen.method in ('POST', 'PUT', 'DELETE')]


# -- the policy as a service ------------------------------------------------------------------------------------------

class PolicySaveTest(_WorkflowCase):

    def test_save_validates_keeps_other_keys_and_audits(self):
        from services.issue_binding_service import jira_policy_for, save_jira_policy
        self.bind(state_names={'note': 'kept'})
        binding, policy = save_jira_policy(self.project_id, POLICY, actor=self.admin)
        self.db.session.expire_all()
        self.assertEqual(binding.state_names['note'], 'kept')
        self.assertEqual(binding.state_names['jira'], {
            'close': {'mode': 'transition', 'transition_id': '51', 'transition_name': 'Resolve'},
            'resolutions': {'false_p': "Won't Do"},
            'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}},
            'reference_issue': 'SAFE-1'})
        (audit,) = self.binding_audits()
        self.assertEqual(audit.action, 'issue_binding_update')
        self.assertIn('workflow policy: close=transition 51', audit.detail)
        self.assertEqual(jira_policy_for(self.jira.id, 'SAFE', project_id=self.project_id), policy)
        self.assertTrue(jira_policy_for(self.jira.id, 'SEC', project_id=self.project_id).is_default)
        self.assertTrue(jira_policy_for(None, 'SAFE', project_id=self.project_id).is_default,
                        'a legacy link has no binding')

    def test_a_refused_policy_writes_nothing(self):
        from services.issue_binding_service import BindingInputError, save_jira_policy
        self.bind(policy={'multi_step': True})
        with self.assertRaises(BindingInputError) as raised:
            save_jira_policy(self.project_id, {'close': {'mode': 'transition'}}, actor=self.admin)
        self.db.session.rollback()
        self.assertIn('transition', raised.exception.user_message())
        from services.issue_binding_service import binding_for
        self.assertEqual(binding_for(self.project_id).state_names, {'jira': {'multi_step': True}})
        self.assertEqual(self.binding_audits(), [])

    def test_the_default_policy_stores_nothing(self):
        from services.issue_binding_service import binding_for, save_jira_policy
        self.bind(policy={'multi_step': True})
        save_jira_policy(self.project_id, {}, actor=self.admin)
        self.db.session.expire_all()
        self.assertIsNone(binding_for(self.project_id).state_names)
        self.assertIn('workflow policy: default', self.binding_audits()[0].detail)

    def test_only_a_jira_binding_has_a_policy(self):
        from services.issue_binding_service import BindingInputError, save_jira_policy
        with self.assertRaises(BindingInputError):
            save_jira_policy(self.project_id, {}, actor=self.admin)


# -- the reference issue's dry run -----------------------------------------------------------------------------------

class DryRunTest(_WorkflowCase):

    def check(self, target, **policy):
        from services.issue_binding_service import check_workflow
        from services.issue_tracker.jira_workflow import Policy
        return check_workflow(self.jira, target, Policy.from_json(policy), issue_type_id='10004')

    def test_the_close_path_and_its_fields_from_an_open_issue(self):
        key = self.server.add_issue('SAFE')
        result = self.check('SAFE', reference_issue=key)
        self.assertTrue(result.ok, result)
        facts = dict(result.facts)
        self.assertEqual(facts['close'], 'Resolve (51) → Done')
        self.assertEqual(facts['close_fields'], 'Resolution ← Done')
        self.assertIn("false_p: Won't Do", facts['resolutions'])
        self.assertIn('reopen_not_read', result.warnings)
        self.assertEqual(self.writes(), [], 'a dry run posts nothing')
        reads = [seen for seen in self.server.seen if seen.path.endswith('/transitions')]
        self.assertEqual([(seen.query.get('expand'), seen.query.get('includeUnavailableTransitions'))
                          for seen in reads], [('transitions.fields', 'true')])
        workflow = result.workflow
        self.assertEqual([t['id'] for t in workflow['transitions']], ['51'])
        self.assertEqual(workflow['resolutions'], ['Done', "Won't Do"])

    def test_the_reopen_path_from_a_done_issue(self):
        key = self.server.add_issue('SAFE', status='Done')
        result = self.check('SAFE', reference_issue=key)
        self.assertEqual(dict(result.facts)['reopen'], 'Reopen (41) → To Do')
        self.assertIn('close_not_read', result.warnings)
        self.assertEqual(self.writes(), [])

    def test_a_field_nothing_fills_is_a_warning_with_its_name(self):
        key = self.server.add_issue('REQ')
        result = self.check('REQ', reference_issue=key)
        self.assertIn('close_fields_missing', result.warnings)
        self.assertEqual(dict(result.facts)['close_missing'], 'Affected service')
        self.assertEqual(result.workflow['required_fields'],
                         [{'id': 'customfield_10432', 'name': 'Affected service', 'type': 'string',
                           'transition_id': '71', 'filled': False}])
        result = self.check('REQ', reference_issue=key,
                            fields={'customfield_10432': {'kind': 'string', 'value': 'Security scan'}})
        self.assertNotIn('close_fields_missing', result.warnings)
        self.assertEqual(dict(result.facts)['close_fields'],
                         'Resolution ← Done · Affected service ← Security scan')

    def test_a_transition_hidden_by_a_condition(self):
        key = self.server.add_issue('HID')
        result = self.check('HID', reference_issue=key)
        self.assertIn('close_hidden', result.warnings)

    def test_several_steps_show_the_first_one(self):
        key = self.server.add_issue('REV')
        self.assertIn('close_no_transition', self.check('REV', reference_issue=key).warnings)
        result = self.check('REV', reference_issue=key, multi_step=True)
        self.assertEqual(dict(result.facts)['close'], 'Start review (21) → In Review …')
        self.assertNotIn('close_no_transition', result.warnings)

    def test_a_missing_or_foreign_reference_issue(self):
        result = self.check('SAFE', reference_issue='SAFE-99')
        self.assertEqual(result.warnings, ('reference_missing',))
        other = self.server.add_issue('SEC')
        foreign = self.check('SAFE', reference_issue=other)
        self.assertEqual((foreign.ok, foreign.reason), (False, 'reference_other_project'))      # SEC-082b L11

    def test_no_reference_issue_reads_nothing(self):
        result = self.check('SAFE')
        self.assertEqual((result.ok, result.facts), (True, ()))
        self.assertEqual(result.warnings, ('no_reference_issue',))
        self.assertEqual(self.server.seen, [])

    def test_validation_carries_it_when_the_policy_names_an_issue(self):
        from services.issue_binding_service import validate_saved, validate_target
        from services.issue_tracker.jira_workflow import Policy
        key = self.server.add_issue('SAFE')
        validation = validate_target(self.jira, 'SAFE', fields={'workflow': Policy.from_json({'reference_issue': key})})
        self.assertTrue(validation.ok, validation)
        self.assertEqual(dict(validation.facts)['close'], 'Resolve (51) → Done')
        self.assertIn('reopen_not_read', validation.warnings)
        self.assertEqual(validation.choices['workflow']['transitions'][0]['id'], '51')
        # Without a reference issue validation is part C's: no transition is read.
        self.server.seen.clear()
        plain = validate_target(self.jira, 'SAFE', fields={})
        self.assertTrue(plain.ok)
        self.assertNotIn('close', dict(plain.facts))
        self.assertFalse([seen for seen in self.server.seen if '/transitions' in seen.path])
        # The section's Validate reads the saved policy.
        binding = self.bind(policy={'reference_issue': key})
        self.assertEqual(dict(validate_saved(binding, actor=self.admin).facts)['close'], 'Resolve (51) → Done')


# -- INTG-06 part A3: the choices a required field offers ------------------------------------------------------------

class FieldChoicesTest(unittest.TestCase):
    """`jira_workflow.field_choices`: each option-like field's `allowedValues` as `{id, name}`, or None when the field
    is not one the engine fills from a list (or Jira listed none, or too many to draw)."""

    @staticmethod
    def doc(kind, allowed, **schema):
        return {'required': True, 'name': 'F', 'schema': {'type': kind, **schema}, 'allowedValues': allowed}

    def choices(self, document, **kwargs):
        from services.issue_tracker.jira_workflow import field_choices
        return field_choices(document, **kwargs)

    def test_each_option_like_type(self):
        for kind, item, expected in (
                ('option', {'id': '1', 'value': 'Low'}, {'id': '1', 'name': 'Low'}),
                ('priority', {'id': '2', 'name': 'High'}, {'id': '2', 'name': 'High'}),
                ('resolution', {'id': '3', 'name': 'Done'}, {'id': '3', 'name': 'Done'}),
                ('version', {'id': '4', 'name': '1.0'}, {'id': '4', 'name': '1.0'}),
                ('component', {'id': '5', 'name': 'API'}, {'id': '5', 'name': 'API'})):
            with self.subTest(kind=kind):
                self.assertEqual(self.choices(self.doc(kind, [item])), [expected])

    def test_arrays_of_the_types_the_engine_fills(self):
        for items, item, expected in (('option', {'id': '1', 'value': 'A'}, {'id': '1', 'name': 'A'}),
                                      ('version', {'id': '4', 'name': '1.0'}, {'id': '4', 'name': '1.0'}),
                                      ('component', {'id': '5', 'name': 'API'}, {'id': '5', 'name': 'API'})):
            with self.subTest(items=items):
                self.assertEqual(self.choices(self.doc('array', [item], items=items)), [expected])

    def test_a_user_field_carries_the_key_the_engine_sends(self):
        cloud = {'accountId': '712020:a', 'displayName': 'Ada', 'emailAddress': 'ada@example.com'}
        server = {'name': 'ada', 'key': 'JIRAUSER1', 'displayName': 'Ada L'}
        self.assertEqual(self.choices(self.doc('user', [cloud])), [{'id': '712020:a', 'name': 'Ada'}])
        self.assertEqual(self.choices(self.doc('user', [server]), user_key='name'),
                         [{'id': 'ada', 'name': 'Ada L'}])

    def test_no_choices_where_the_engine_cannot_fill_from_a_list(self):
        self.assertIsNone(self.choices(self.doc('string', [{'id': '1', 'value': 'x'}])))
        self.assertIsNone(self.choices(self.doc('array', [{'accountId': 'a'}], items='user')))
        self.assertIsNone(self.choices(self.doc('array', [{'value': 'x'}], items='string')))
        self.assertIsNone(self.choices(self.doc('option', [], )))
        self.assertIsNone(self.choices({'required': True, 'schema': {'type': 'option'}}))
        self.assertIsNone(self.choices(self.doc('option', 'not a list')))

    def test_garbage_items_are_skipped_and_a_huge_list_is_not_drawn(self):
        self.assertEqual(self.choices(self.doc('option', ['x', None, {'id': '1', 'value': 'A'}, {}])),
                         [{'id': '1', 'name': 'A'}])
        from services.issue_tracker.jira_workflow import MAX_CHOICES
        many = [{'id': str(n), 'value': f'v{n}'} for n in range(MAX_CHOICES + 1)]
        self.assertIsNone(self.choices(self.doc('option', many)))
        self.assertEqual(len(self.choices(self.doc('option', many[:MAX_CHOICES]))), MAX_CHOICES)


class RequiredFieldChoicesTest(_WorkflowCase):
    """`check_workflow`'s required-field rows carry `allowed`; the engine fills by the stored name or id."""

    def setUp(self):
        super().setUp()
        self.server.add_project('OPT', workflow='option_fields')

    def check(self, **policy):
        from services.issue_binding_service import check_workflow
        from services.issue_tracker.jira_workflow import Policy
        key = self.server.add_issue('OPT')
        return check_workflow(self.jira, 'OPT', Policy.from_json({'reference_issue': key, **policy}),
                              issue_type_id='10004')

    def test_the_rows_carry_allowed_values_only_where_jira_listed_them(self):
        rows = {row['id']: row for row in self.check().workflow['required_fields']}
        self.assertEqual(set(rows), {'customfield_10500', 'fixVersions', 'customfield_10503'})
        self.assertEqual(rows['customfield_10500']['allowed'],
                         [{'id': '10600', 'name': 'Low'}, {'id': '10601', 'name': 'Medium'},
                          {'id': '10602', 'name': 'High'}])
        self.assertEqual(rows['customfield_10500']['type'], 'option')
        self.assertEqual([item['name'] for item in rows['fixVersions']['allowed']], ['1.0', '1.1', '2.0'])
        self.assertEqual(rows['fixVersions']['type'], 'array')
        self.assertNotIn('allowed', rows['customfield_10503'], 'Jira lists no users: the row stays as it was')
        self.assertEqual(rows['customfield_10503']['type'], 'user')

    def test_a_row_without_allowed_is_exactly_what_part_a2_drew(self):
        key = self.server.add_issue('REQ')
        from services.issue_binding_service import check_workflow
        from services.issue_tracker.jira_workflow import Policy
        result = check_workflow(self.jira, 'REQ', Policy.from_json({'reference_issue': key}), issue_type_id='10004')
        self.assertEqual(result.workflow['required_fields'],
                         [{'id': 'customfield_10432', 'name': 'Affected service', 'type': 'string',
                           'transition_id': '71', 'filled': False}])

    def test_a_stored_name_is_filled_as_the_id_the_field_offers(self):
        from services.issue_tracker import jira_workflow as wf
        key = self.server.add_issue('OPT')
        policy = wf.Policy.from_json({'fields': {
            'customfield_10500': {'kind': 'option', 'value': 'High'},
            'fixVersions': {'kind': 'array', 'value': ['1.0', '2.0']},
            'customfield_10503': {'kind': 'user', 'value': '712020:abc'}}})
        from services.issue_tracker.jira import JiraTrackerService
        _ok, read = JiraTrackerService(connection=self.jira, policy=policy).read_workflow(key)
        plan = wf.plan_transition(read['transitions'], wf.CLOSE, policy, 'mitigated', user_key='accountId')
        self.assertEqual(plan.kind, 'direct', plan)
        self.assertEqual(plan.fields['customfield_10500'], {'id': '10602'})
        self.assertEqual(plan.fields['fixVersions'], [{'id': '10700'}, {'id': '10702'}])
        self.assertEqual(plan.fields['customfield_10503'], {'accountId': '712020:abc'})

    def test_a_stored_id_fills_the_same_way(self):
        from services.issue_tracker import jira_workflow as wf
        key = self.server.add_issue('OPT')
        policy = wf.Policy.from_json({'fields': {'customfield_10500': {'kind': 'option', 'value': '10601'}}})
        from services.issue_tracker.jira import JiraTrackerService
        _ok, read = JiraTrackerService(connection=self.jira, policy=policy).read_workflow(key)
        close = next(t for t in read['transitions'] if t['id'] == '72')
        self.assertEqual(wf.fill_fields(close, reason='mitigated', policy=policy).values['customfield_10500'],
                         {'id': '10601'})


class SaveRefusesUnofferedValuesTest(_WorkflowCase):
    """`save_binding` refuses a policy value Jira does not offer when the validation that runs with the save read the
    list, before anything is written; a value the saved policy already holds is kept."""

    def setUp(self):
        super().setUp()
        self.server.add_project('OPT', workflow='option_fields')
        self.key = self.server.add_issue('OPT')

    def policy(self, **fields):
        from services.issue_tracker.jira_workflow import Policy
        return Policy.from_json({'reference_issue': self.key, 'fields': {
            field_id: {'kind': kind, 'value': value} for field_id, (kind, value) in fields.items()}})

    def save(self, policy):
        from services.issue_binding_service import save_binding
        return save_binding(self.project_id, self.jira.id, 'OPT', actor=self.admin, jira={'workflow': policy})

    def test_a_value_outside_the_list_raises_before_the_row_is_written(self):
        from models.native import NativeIssueTrackerBinding
        from services.issue_binding_service import BindingInputError
        with self.assertRaises(BindingInputError) as caught:
            self.save(self.policy(customfield_10500=('option', 'Critical')))
        self.assertEqual(caught.exception.msgid, '%(field)s does not offer "%(value)s". Jira lists: %(offered)s.')
        self.assertEqual(caught.exception.params,
                         {'field': 'Impact', 'value': 'Critical', 'offered': 'Low, Medium, High'})
        self.assertEqual(str(caught.exception), 'Impact does not offer "Critical". Jira lists: Low, Medium, High.')
        self.assertIsNotNone(caught.exception.validation, 'the form is drawn again with the lists the check read')
        self.assertEqual(self.db.session.query(NativeIssueTrackerBinding).count(), 0)
        self.assertEqual(self.binding_audits(), [])

    def test_the_list_is_cut_after_ten_names(self):
        from services.issue_binding_service import BindingInputError
        from tests.integrations import fake_jira
        original = fake_jira.IMPACT['allowedValues']
        self.addCleanup(fake_jira.IMPACT.__setitem__, 'allowedValues', original)
        fake_jira.IMPACT['allowedValues'] = [{'id': str(20000 + n), 'value': f'V{n:02d}'} for n in range(14)]
        with self.assertRaises(BindingInputError) as caught:
            self.save(self.policy(customfield_10500=('option', 'Nope')))
        self.assertEqual(caught.exception.params['offered'],
                         ', '.join(f'V{n:02d}' for n in range(10)) + ', …')

    def test_a_value_that_is_offered_saves(self):
        binding, validation, created = self.save(self.policy(customfield_10500=('option', 'High'),
                                                             fixVersions=('array', ['1.0', '2.0'])))
        self.assertTrue(created and validation.ok)

    def test_an_unchanged_stale_value_is_kept(self):
        self.bind('OPT', policy={'reference_issue': self.key, 'fields': {
            'customfield_10500': {'kind': 'option', 'value': 'Critical'}}})
        binding, validation, created = self.save(self.policy(customfield_10500=('option', 'Critical')))
        self.assertFalse(created)
        self.assertTrue(validation.ok)

    def test_a_changed_stale_value_is_refused(self):
        from services.issue_binding_service import BindingInputError
        self.bind('OPT', policy={'reference_issue': self.key, 'fields': {
            'customfield_10500': {'kind': 'option', 'value': 'Critical'}}})
        with self.assertRaises(BindingInputError):
            self.save(self.policy(customfield_10500=('option', 'Urgent')))

    def test_no_reference_issue_means_no_list_and_no_refusal(self):
        from services.issue_tracker.jira_workflow import Policy
        binding, validation, created = self.save(Policy.from_json({'fields': {
            'customfield_10500': {'kind': 'option', 'value': 'Critical'}}}))
        self.assertTrue(created)

    def test_a_field_the_check_did_not_list_is_not_refused(self):
        # A policy value for a field no transition of the reference issue requires has no list to be checked against.
        binding, validation, created = self.save(self.policy(customfield_99999=('string', 'anything')))
        self.assertTrue(created)

    def test_a_save_that_changes_nothing_but_the_target_is_not_blocked_by_other_fields(self):
        binding, validation, created = self.save(self.policy(customfield_10503=('user', 'anyone')))
        self.assertTrue(created)


# -- the adapter through the engine ----------------------------------------------------------------------------------

class SyncThroughTheEngineTest(_WorkflowCase):

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()

    def test_close_fills_resolution_from_the_close_reason(self):
        from services.issue_sync_service import SYNC_CLOSED, sync_single_finding
        self.bind('SAFE')
        for title, flags, resolution in (('fixed', {'mitigated': True}, '10000'),
                                         ('not real', {'false_p': True}, '10001')):
            with self.subTest(title=title):
                fid = self.finding(title, **flags)
                key = self.server.add_issue('SAFE')
                self.jira_link(fid, key)
                self.assertEqual(sync_single_finding(self.app, fid), SYNC_CLOSED)
                post = self.server.transition_posts[-1]
                self.assertEqual(post[2], {'transition': {'id': '51'}, 'fields': {'resolution': {'id': resolution}}})
                self.assertEqual(self.server.issue(key)['_status'], 'Done')

    def test_a_policy_field_is_sent(self):
        from services.issue_sync_service import SYNC_CLOSED, sync_single_finding
        self.bind('REQ', policy={'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}}})
        fid = self.finding('fixed', mitigated=True)
        key = self.server.add_issue('REQ')
        self.jira_link(fid, key, project='REQ')
        self.assertEqual(sync_single_finding(self.app, fid), SYNC_CLOSED)
        self.assertEqual(self.server.transition_posts[-1][2]['fields'],
                         {'resolution': {'id': '10000'}, 'customfield_10432': 'Security scan'})

    def test_several_steps_when_the_policy_says_so_and_audited(self):
        from services.issue_sync_service import SYNC_CLOSED, sync_single_finding
        self.bind('REV', policy={'multi_step': True})
        fid = self.finding('fixed', mitigated=True)
        key = self.server.add_issue('REV')
        self.jira_link(fid, key, project='REV')
        self.assertEqual(sync_single_finding(self.app, fid), SYNC_CLOSED)
        self.assertEqual([post[1] for post in self.server.transition_posts], ['21', '81'])
        (audit,) = self.audits('issue_auto_closed', fid)
        self.assertIn('via In Review', audit.detail)

    def test_reopen_clears_a_resolution_the_workflow_kept(self):
        from services.issue_sync_service import SYNC_REOPENED, sync_single_finding
        self.bind('SAFE')
        fid = self.finding('active again')
        key = self.server.add_issue('SAFE', status='Done')
        self.server.issue(key)['fields']['resolution'] = {'id': '10000', 'name': 'Done'}
        self.jira_link(fid, key, status='closed')
        self.assertEqual(sync_single_finding(self.app, fid), SYNC_REOPENED)
        self.assertEqual(self.server.issue(key)['_status'], 'To Do')
        self.assertIsNone(self.server.issue(key)['fields']['resolution'])
        puts = [seen for seen in self.server.seen if seen.method == 'PUT']
        self.assertEqual([seen.json for seen in puts], [{'fields': {'resolution': None}}])

    def test_a_refused_clear_is_not_a_failure(self):
        from services.issue_sync_service import SYNC_REOPENED, sync_single_finding
        self.bind('SAFE')
        fid = self.finding('active again')
        key = self.server.add_issue('SAFE', status='Done')
        self.server.issue(key)['fields']['resolution'] = {'id': '10000', 'name': 'Done'}
        self.server.on('PUT', f'/rest/api/3/issue/{key}', 400,
                       {'errors': {'resolution': "Field 'resolution' cannot be set."}})
        self.jira_link(fid, key, status='closed')
        with self.assertLogs('services.issue_tracker.jira', level='INFO') as logs:
            self.assertEqual(sync_single_finding(self.app, fid), SYNC_REOPENED)
        self.assertIn('resolution', '\n'.join(logs.output))

    def test_an_unfillable_field_is_a_dead_letter_at_once_and_held_from_the_drift(self):
        from services.issue_delivery_service import Pacer, deliver_issue_obligations, stage_issue_sync
        from services.issue_drift_service import drifted_links
        self.bind('REQ')
        fid = self.finding('fixed', mitigated=True)
        key = self.server.add_issue('REQ')
        self.jira_link(fid, key, project='REQ')
        stage_issue_sync(fid)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        counts = deliver_issue_obligations(self.app, now=now, owner='w1', pacer=Pacer(sleep=lambda _s: None))
        (row,) = self.rows()
        self.assertEqual((row.status, row.attempts), ('dead_letter', 1))
        self.assertTrue(row.last_error.startswith('not retried (rejected)'), row.last_error)
        self.assertIn('Affected service', row.last_error)
        self.assertEqual(counts['refused'], 1)
        self.assertEqual(self.link_of(fid).last_error_class, 'rejected')
        self.assertEqual(self.server.transition_posts, [])
        # The drift sweep does not stage it again within three hours; after them it does (a fixed policy is then
        # picked up without a requeue).
        self.assertEqual(drifted_links(self.db.session, now=now + timedelta(hours=2)), [])
        self.assertEqual([f for _l, f, _w in drifted_links(self.db.session, now=now + timedelta(hours=3, minutes=1))],
                         [fid])


class ClosingSettingIsGoneTest(unittest.TestCase):
    """D14: `JIRA_CLOSE_TRANSITION_ID` is read nowhere and offered nowhere; the row, if any, stays untouched."""

    def test_no_reader_and_no_registry_entry(self):
        for root in ('services', 'routes', 'models', 'utils', 'templates', 'static'):
            for path in (ROOT / root).rglob('*'):
                if path.suffix in ('.py', '.html', '.js') and path.is_file():
                    with self.subTest(path=str(path.relative_to(ROOT))):
                        self.assertNotIn('JIRA_CLOSE_TRANSITION_ID', path.read_text(encoding='utf-8'))
        self.assertNotIn('JIRA_CLOSE_TRANSITION_ID', (ROOT / 'app.py').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
