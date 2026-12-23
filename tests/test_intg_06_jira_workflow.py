"""INTG-06 part A1: the Jira workflow engine's pure functions (services/issue_tracker/jira_workflow.py, plan §3.2,
§3.3).

No network, no database: transitions are the documents Jira's `GET /issue/{key}/transitions?expand=transitions.fields`
answers, written out here (Cloud's and Data Center's default resolution names both appear). Covered:

- the transition by status category, and the one a binding names (by id or name; a name the issue does not offer
  falls back to the category rule with a note);
- the ranking between several candidates (the binding's, then the fillable ones, then the name preference);
- `resolution` from the close reason through `DEFAULT_RESOLUTION_NAMES` (every reason, Cloud and Data Center names, a
  project that has none of them, a binding's own name), and another required field from the policy;
- an unfillable field is `rejected` and settled; an issue already in the target category needs no transition;
- several steps: off by default, at most `MAX_TRANSITION_HOPS` posts, forward only, a cycle stops;
- the diagnosis of "no transition" from `includeUnavailableTransitions`;
- the policy's JSON: lenient reading, strict parsing, only what differs is stored.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.issue_tracker import jira_workflow as wf  # noqa: E402

RES_CLOUD = [{'id': '10000', 'name': 'Done'}, {'id': '10001', 'name': "Won't Do"},
             {'id': '10002', 'name': 'Duplicate'}, {'id': '10003', 'name': 'Cannot Reproduce'}]
RES_DC = [{'id': '1', 'name': 'Fixed'}, {'id': '2', 'name': "Won't Fix"}, {'id': '3', 'name': 'Duplicate'},
          {'id': '4', 'name': 'Incomplete'}, {'id': '5', 'name': 'Cannot Reproduce'}]


def resolution_field(allowed=RES_CLOUD, *, required=True):
    return {'required': required, 'hasDefaultValue': False, 'name': 'Resolution', 'key': 'resolution',
            'schema': {'type': 'resolution', 'system': 'resolution'}, 'allowedValues': list(allowed),
            'operations': ['set']}


def custom_field(field_id='customfield_10432', name='Affected service', schema=None, allowed=None):
    field = {'required': True, 'hasDefaultValue': False, 'name': name, 'key': field_id,
             'schema': schema or {'type': 'string', 'customId': 10432,
                                  'custom': 'com.atlassian.jira.plugin.system.customfieldtypes:textfield'}}
    if allowed is not None:
        field['allowedValues'] = allowed
    return field


def T(tid, name, to, category, *, fields=None, available=True):
    """A transition document as Jira's transitions read gives it."""
    return {'id': tid, 'name': name, 'hasScreen': bool(fields), 'isAvailable': available,
            'to': {'name': to, 'id': f'status-{to}', 'statusCategory': {'key': category}}, 'fields': fields or {}}


SIMPLE_OPEN = [T('21', 'Start progress', 'In Progress', 'indeterminate'), T('31', 'Done', 'Done', 'done')]
SIMPLE_DONE = [T('41', 'Reopen', 'To Do', 'new'), T('61', 'Back to work', 'In Progress', 'indeterminate')]


class ConstantsTest(unittest.TestCase):
    """O4 (no idle settings): these are code constants, not settings."""

    def test_the_constants(self):
        self.assertEqual(wf.MAX_TRANSITION_HOPS, 3)
        self.assertEqual(wf.CLOSE_NAME_PREFERENCE, ('Done', 'Close', 'Closed', 'Resolve', 'Resolved', 'Complete'))
        self.assertEqual(wf.REOPEN_NAME_PREFERENCE, ('Reopen', 'Reopened', 'To Do', 'Backlog', 'Open'))
        self.assertEqual(set(wf.DEFAULT_RESOLUTION_NAMES),
                         {'mitigated', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted', 'inactive'})
        self.assertEqual(wf.DEFAULT_RESOLUTION_NAMES['mitigated'][0], 'Done')


class CategoryChoiceTest(unittest.TestCase):

    def test_close_takes_the_transition_into_done(self):
        plan = wf.plan_transition(SIMPLE_OPEN, wf.CLOSE, current_category='new')
        self.assertEqual((plan.kind, plan.transition_id, plan.to_status), ('direct', '31', 'Done'))
        self.assertEqual(plan.fields, {})

    def test_reopen_prefers_to_do_then_in_progress(self):
        plan = wf.plan_transition(SIMPLE_DONE, wf.REOPEN, current_category='done')
        self.assertEqual((plan.kind, plan.transition_id), ('direct', '41'))
        plan = wf.plan_transition(SIMPLE_DONE[1:], wf.REOPEN, current_category='done')
        self.assertEqual((plan.kind, plan.transition_id), ('direct', '61'))

    def test_two_done_transitions_go_by_the_name_preference(self):
        transitions = [T('91', "Won't do it", 'Rejected', 'done'), T('35', 'Close', 'Closed', 'done')]
        self.assertEqual(wf.plan_transition(transitions, wf.CLOSE).transition_id, '35')
        # Case-insensitive prefix: "Resolve issue" counts as "Resolve".
        transitions = [T('91', 'Archive', 'Archived', 'done'), T('52', 'resolve issue', 'Resolved', 'done')]
        self.assertEqual(wf.plan_transition(transitions, wf.CLOSE).transition_id, '52')
        # No preferred name: the order Jira listed them in.
        transitions = [T('93', 'Ship', 'Shipped', 'done'), T('94', 'Archive', 'Archived', 'done')]
        self.assertEqual(wf.plan_transition(transitions, wf.CLOSE).transition_id, '93')

    def test_a_fillable_transition_beats_a_preferred_name(self):
        transitions = [T('31', 'Done', 'Done', 'done', fields={'customfield_10432': custom_field()}),
                       T('92', 'Finish', 'Finished', 'done')]
        plan = wf.plan_transition(transitions, wf.CLOSE)
        self.assertEqual((plan.kind, plan.transition_id), ('direct', '92'))

    def test_an_unavailable_transition_is_never_chosen(self):
        transitions = [T('31', 'Done', 'Done', 'done', available=False), T('93', 'Ship', 'Shipped', 'done')]
        self.assertEqual(wf.plan_transition(transitions, wf.CLOSE).transition_id, '93')


class NamedTransitionTest(unittest.TestCase):

    TRANSITIONS = [T('31', 'Done', 'Done', 'done'), T('91', "Won't do it", 'Rejected', 'done')]

    def test_the_binding_s_transition_by_id_or_name(self):
        by_id = wf.Policy.from_json({'close': {'mode': 'transition', 'transition_id': '91'}})
        self.assertEqual(wf.plan_transition(self.TRANSITIONS, wf.CLOSE, by_id).transition_id, '91')
        by_name = wf.Policy.from_json({'close': {'mode': 'transition', 'transition_name': "won't DO it"}})
        plan = wf.plan_transition(self.TRANSITIONS, wf.CLOSE, by_name)
        self.assertEqual(plan.transition_id, '91')
        self.assertEqual(plan.notes, ())

    def test_a_transition_this_issue_does_not_offer_falls_back_to_the_category(self):
        policy = wf.Policy.from_json({'close': {'mode': 'transition', 'transition_id': '777'}})
        plan = wf.plan_transition(self.TRANSITIONS, wf.CLOSE, policy)
        self.assertEqual((plan.kind, plan.transition_id), ('direct', '31'))
        self.assertIn('policy_transition_unavailable', plan.notes)

    def test_a_named_transition_into_another_category_is_not_taken(self):
        policy = wf.Policy.from_json({'close': {'mode': 'transition', 'transition_id': '21'}})
        plan = wf.plan_transition(SIMPLE_OPEN, wf.CLOSE, policy)
        self.assertEqual(plan.transition_id, '31')
        self.assertIn('policy_transition_unavailable', plan.notes)

    def test_reopen_has_its_own_rule(self):
        policy = wf.Policy.from_json({'reopen': {'mode': 'transition', 'transition_id': '61'}})
        self.assertEqual(wf.plan_transition(SIMPLE_DONE, wf.REOPEN, policy).transition_id, '61')
        self.assertEqual(wf.plan_transition(SIMPLE_OPEN, wf.CLOSE, policy).transition_id, '31')


class ResolutionTest(unittest.TestCase):
    """K19 (a): the close reason picks the first name of its list the project has; a binding can name its own."""

    CLOUD = {'mitigated': '10000', 'false_p': '10001', 'duplicate': '10002', 'out_of_scope': '10001',
             'risk_accepted': '10001', None: '10000'}
    DC = {'mitigated': '1', 'false_p': '2', 'duplicate': '3', 'out_of_scope': '2', 'risk_accepted': '2', None: '1'}

    def plan(self, allowed, reason, policy=None):
        transitions = [T('51', 'Resolve', 'Done', 'done', fields={'resolution': resolution_field(allowed)})]
        return wf.plan_transition(transitions, wf.CLOSE, policy, reason)

    def test_every_reason_with_cloud_and_data_center_names(self):
        for allowed, expected in ((RES_CLOUD, self.CLOUD), (RES_DC, self.DC)):
            for reason, resolution_id in expected.items():
                with self.subTest(names=allowed[0]['name'], reason=reason):
                    plan = self.plan(allowed, reason)
                    self.assertEqual(plan.kind, 'direct')
                    self.assertEqual(plan.fields, {'resolution': {'id': resolution_id}})

    def test_an_unknown_reason_is_inactive(self):
        self.assertEqual(self.plan(RES_CLOUD, 'something else').fields, {'resolution': {'id': '10000'}})

    def test_a_project_with_none_of_the_names_cannot_close(self):
        plan = self.plan([{'id': '9', 'name': 'Obsolete'}], 'mitigated')
        self.assertEqual((plan.kind, plan.refusal, plan.settled), ('refused', 'unfillable', True))
        self.assertEqual(plan.missing, ('Resolution',))

    def test_the_binding_s_own_name(self):
        policy = wf.Policy.from_json({'resolutions': {'false_p': 'cannot reproduce'}})
        self.assertEqual(self.plan(RES_CLOUD, 'false_p', policy).fields, {'resolution': {'id': '10003'}})
        self.assertEqual(self.plan(RES_CLOUD, 'mitigated', policy).fields, {'resolution': {'id': '10000'}},
                         'the other reasons keep the default list')

    def test_a_binding_name_the_project_lacks_is_not_guessed(self):
        policy = wf.Policy.from_json({'resolutions': {'mitigated': 'Fixed'}})
        plan = self.plan(RES_CLOUD, 'mitigated', policy)
        self.assertEqual((plan.kind, plan.settled, plan.missing), ('refused', True, ('Resolution',)))

    def test_resolution_for(self):
        self.assertEqual(wf.resolution_for('duplicate', None, RES_DC), ({'id': '3'}, 'Duplicate'))
        self.assertEqual(wf.resolution_for('mitigated', None, [{'id': '9', 'name': 'Obsolete'}]), (None, None))

    def test_an_optional_resolution_is_not_sent(self):
        transitions = [T('51', 'Resolve', 'Done', 'done', fields={'resolution': resolution_field(required=False)})]
        self.assertEqual(wf.plan_transition(transitions, wf.CLOSE, None, 'mitigated').fields, {})


class PolicyFieldTest(unittest.TestCase):

    def test_another_required_field_from_the_policy(self):
        fields = {'resolution': resolution_field(), 'customfield_10432': custom_field()}
        transitions = [T('51', 'Resolve', 'Done', 'done', fields=fields)]
        policy = wf.Policy.from_json({'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}}})
        plan = wf.plan_transition(transitions, wf.CLOSE, policy, 'false_p')
        self.assertEqual(plan.kind, 'direct')
        self.assertEqual(plan.fields, {'resolution': {'id': '10001'}, 'customfield_10432': 'Security scan'})
        self.assertEqual(dict(plan.filled), {'Resolution': "Won't Do", 'Affected service': 'Security scan'})

    def test_shapes_by_schema(self):
        option = custom_field('customfield_1', 'Team', {'type': 'option'},
                              allowed=[{'id': '7', 'value': 'Platform'}, {'id': '8', 'value': 'Payments'}])
        number = custom_field('customfield_2', 'Effort', {'type': 'number'})
        versions = custom_field('fixVersions', 'Fix versions', {'type': 'array', 'items': 'version'},
                                allowed=[{'id': '100', 'name': '1.0'}, {'id': '101', 'name': '1.1'}])
        user = custom_field('customfield_3', 'Reviewer', {'type': 'user'})
        transition = T('51', 'Resolve', 'Done', 'done', fields={
            'customfield_1': option, 'customfield_2': number, 'fixVersions': versions, 'customfield_3': user})
        policy = wf.Policy.from_json({'fields': {
            'customfield_1': {'kind': 'option', 'value': 'payments'},
            'customfield_2': {'kind': 'number', 'value': '3'},
            'fixVersions': {'kind': 'array', 'value': ['1.1']},
            'customfield_3': {'kind': 'user', 'value': '712020:abc'}}})
        fill = wf.fill_fields(transition, reason='mitigated', policy=policy)
        self.assertTrue(fill.ok, fill)
        self.assertEqual(fill.values, {'customfield_1': {'id': '8'}, 'customfield_2': 3,
                                       'fixVersions': [{'id': '101'}], 'customfield_3': {'accountId': '712020:abc'}})
        # Data Center names its users (part B passes the key).
        fill = wf.fill_fields(transition, reason='mitigated', policy=policy, user_key='name')
        self.assertEqual(fill.values['customfield_3'], {'name': '712020:abc'})

    def test_values_that_do_not_fit_are_missing(self):
        transition = T('51', 'Resolve', 'Done', 'done', fields={
            'customfield_1': custom_field('customfield_1', 'Team', {'type': 'option'},
                                          allowed=[{'id': '7', 'value': 'Platform'}]),
            'customfield_4': custom_field('customfield_4', 'Due', {'type': 'date'}),
            'customfield_5': custom_field('customfield_5', 'Area', {
                'type': 'option-with-child',
                'custom': 'com.atlassian.jira.plugin.system.customfieldtypes:cascadingselect'})})
        policy = wf.Policy.from_json({'fields': {
            'customfield_1': {'kind': 'option', 'value': 'Nope'},
            'customfield_4': {'kind': 'string', 'value': '2026-12-31'},
            'customfield_5': {'kind': 'string', 'value': 'x'}}})
        fill = wf.fill_fields(transition, policy=policy)
        self.assertFalse(fill.ok)
        self.assertEqual(set(fill.missing), {'Team', 'Due', 'Area'})


class RefusalTest(unittest.TestCase):

    def test_an_unfillable_field_is_rejected_and_settled(self):
        transitions = [T('71', 'Close', 'Done', 'done', fields={'customfield_10432': custom_field()})]
        plan = wf.plan_transition(transitions, wf.CLOSE, None, 'mitigated')
        self.assertEqual((plan.kind, plan.refusal, plan.settled, plan.transition_id), ('refused', 'unfillable', True,
                                                                                         '71'))
        failure = wf.refusal_failure(plan, wf.CLOSE, 'SEC-1', 'To Do')
        self.assertEqual(failure.error_class, 'rejected')
        self.assertTrue(failure.settled)
        self.assertIn("'Close'", failure)
        self.assertIn('Affected service', failure)
        self.assertIn('issue tracker target settings', failure)

    def test_no_transition_into_the_category_is_rejected_and_not_settled(self):
        plan = wf.plan_transition([T('21', 'Start progress', 'In Progress', 'indeterminate')], wf.CLOSE)
        self.assertEqual((plan.kind, plan.refusal, plan.settled), ('refused', 'no_transition', False))
        failure = wf.refusal_failure(plan, wf.CLOSE, 'SEC-1', 'To Do')
        self.assertEqual((failure.error_class, failure.settled), ('rejected', False))
        self.assertIn('done', failure)
        self.assertIn('To Do', failure)

    def test_a_plain_failure_is_not_settled(self):
        from services.issue_tracker.errors import TrackerFailure
        self.assertFalse(TrackerFailure('x', status=400).settled)


class AlreadyThereTest(unittest.TestCase):
    """D6 / C-4: an issue already in the target category needs no transition (one rule for C and INTG-06)."""

    def test_the_short_circuit(self):
        self.assertTrue(wf.already_there(wf.CLOSE, 'done'))
        self.assertFalse(wf.already_there(wf.CLOSE, 'indeterminate'))
        for category in ('new', 'indeterminate', 'undefined'):
            self.assertTrue(wf.already_there(wf.REOPEN, category), category)
        self.assertFalse(wf.already_there(wf.REOPEN, 'done'))
        self.assertFalse(wf.already_there(wf.CLOSE, None), 'an unread category is not a reason to skip')
        plan = wf.plan_transition([], wf.CLOSE, current_category='done')
        self.assertEqual(plan.kind, 'none')

    def test_walk_makes_no_call_when_already_there(self):
        calls = []
        result = wf.walk(wf.CLOSE, None, 'mitigated', status='Done', category='done',
                         read=lambda: calls.append('read'), post=lambda plan: calls.append('post'))
        self.assertTrue(result.ok)
        self.assertEqual(calls, [])


class FakeWorkflow:
    """A workflow graph for `walk`: status -> [transition documents]; `read` and `post` move one issue through it."""

    def __init__(self, graph, start):
        self.graph = graph
        self.status = start
        self.posts = []
        self.reads = 0

    def read(self):
        self.reads += 1
        return [t for t in self.graph.get(self.status, []) if t.get('isAvailable', True)], None

    def read_all(self):
        return list(self.graph.get(self.status, [])), None

    def post(self, plan):
        self.posts.append((plan.transition_id, plan.fields))
        self.status = plan.to_status
        return True, ''


REVIEW = {
    'To Do': [T('21', 'Start review', 'In Review', 'indeterminate'), T('11', 'Backlog', 'Backlog', 'new')],
    'In Review': [T('81', 'Approve', 'Done', 'done', fields={'resolution': resolution_field()}),
                  T('12', 'Reject', 'To Do', 'new')],
}


class MultiStepTest(unittest.TestCase):

    def walk(self, graph, start, policy, **kwargs):
        flow = FakeWorkflow(graph, start)
        result = wf.walk(wf.CLOSE, policy, 'mitigated', status=start, category='new', read=flow.read,
                         post=flow.post, **kwargs)
        return flow, result

    def test_off_by_default_no_direct_transition_is_refused(self):
        flow, result = self.walk(REVIEW, 'To Do', None)
        self.assertFalse(result.ok)
        self.assertEqual(result.failure.error_class, 'rejected')
        self.assertEqual(flow.posts, [])

    def test_on_walks_forward_to_done(self):
        flow, result = self.walk(REVIEW, 'To Do', wf.Policy.from_json({'multi_step': True}))
        self.assertTrue(result.ok, result.failure)
        self.assertEqual([tid for tid, _f in flow.posts], ['21', '81'])
        self.assertEqual(flow.posts[1][1], {'resolution': {'id': '10000'}})
        self.assertEqual(result.steps, ('In Review',))
        self.assertEqual(flow.status, 'Done')

    def test_at_most_three_posts(self):
        chain = {'To Do': [T('1', 'a', 'A', 'indeterminate')], 'A': [T('2', 'b', 'B', 'indeterminate')],
                 'B': [T('3', 'c', 'C', 'indeterminate')], 'C': [T('4', 'Done', 'Done', 'done')]}
        flow, result = self.walk(chain, 'To Do', wf.Policy.from_json({'multi_step': True}))
        self.assertFalse(result.ok)
        self.assertLessEqual(len(flow.posts), wf.MAX_TRANSITION_HOPS)
        self.assertEqual([tid for tid, _f in flow.posts], ['1', '2'], 'two steps leave room for the last one only')
        self.assertIn('stopped at B', result.failure)
        self.assertEqual(flow.status, 'B', 'the issue stays where it got to')
        # One step shorter reaches Done in three posts.
        chain['B'] = [T('4', 'Done', 'Done', 'done')]
        flow, result = self.walk(chain, 'To Do', wf.Policy.from_json({'multi_step': True}))
        self.assertTrue(result.ok)
        self.assertEqual(len(flow.posts), 3)
        self.assertEqual(result.steps, ('A', 'B'))

    def test_a_cycle_is_refused(self):
        cycle = {'In Progress': [T('2', 'Review', 'Review', 'indeterminate')],
                 'Review': [T('3', 'Back', 'In Progress', 'indeterminate')]}
        flow = FakeWorkflow(cycle, 'In Progress')
        result = wf.walk(wf.CLOSE, wf.Policy.from_json({'multi_step': True}), None, status='In Progress',
                         category='indeterminate', read=flow.read, post=flow.post)
        self.assertFalse(result.ok)
        self.assertEqual([tid for tid, _f in flow.posts], ['2'])
        self.assertIn('stopped at Review', result.failure)

    def test_never_backwards(self):
        backwards = {'In Progress': [T('11', 'Stop', 'To Do', 'new')], 'To Do': [T('31', 'Done', 'Done', 'done')]}
        flow = FakeWorkflow(backwards, 'In Progress')
        result = wf.walk(wf.CLOSE, wf.Policy.from_json({'multi_step': True}), None, status='In Progress',
                         category='indeterminate', read=flow.read, post=flow.post)
        self.assertFalse(result.ok)
        self.assertEqual(flow.posts, [])

    def test_a_step_needs_its_own_fields_filled(self):
        graph = {'To Do': [T('21', 'Start review', 'In Review', 'indeterminate',
                              fields={'customfield_10432': custom_field()})],
                 'In Review': [T('81', 'Approve', 'Done', 'done')]}
        flow, result = self.walk(graph, 'To Do', wf.Policy.from_json({'multi_step': True}))
        self.assertFalse(result.ok)
        self.assertEqual(flow.posts, [])

    def test_reopen_does_not_walk(self):
        graph = {'Done': [T('61', 'Archive', 'Archived', 'done')]}
        flow = FakeWorkflow(graph, 'Done')
        result = wf.walk(wf.REOPEN, wf.Policy.from_json({'multi_step': True}), None, status='Done', category='done',
                         read=flow.read, post=flow.post)
        self.assertFalse(result.ok)
        self.assertEqual(flow.posts, [])


class DiagnosisTest(unittest.TestCase):
    """Cloud's `includeUnavailableTransitions`: why no transition was offered."""

    def test_diagnose_refusal(self):
        self.assertEqual(wf.diagnose_refusal(wf.CLOSE, [T('31', 'Done', 'Done', 'done', available=False)]), 'hidden')
        self.assertEqual(wf.diagnose_refusal(wf.CLOSE, []), 'no_permission')
        self.assertEqual(wf.diagnose_refusal(wf.CLOSE, SIMPLE_OPEN[:1]), 'none')
        self.assertEqual(wf.diagnose_refusal(wf.REOPEN, [T('41', 'Reopen', 'To Do', 'new', available=False)]),
                         'hidden')

    def test_walk_reads_the_unavailable_ones_once_and_says_why(self):
        graph = {'To Do': [T('21', 'Start progress', 'In Progress', 'indeterminate'),
                           T('31', 'Done', 'Done', 'done', available=False)]}
        flow = FakeWorkflow(graph, 'To Do')
        result = wf.walk(wf.CLOSE, None, None, status='To Do', category='new', read=flow.read, post=flow.post,
                         read_unavailable=flow.read_all)
        self.assertFalse(result.ok)
        self.assertIn('workflow condition', result.failure)
        self.assertEqual(result.diagnosis, 'hidden')

        flow = FakeWorkflow({'To Do': []}, 'To Do')
        result = wf.walk(wf.CLOSE, None, None, status='To Do', category='new', read=flow.read, post=flow.post,
                         read_unavailable=flow.read_all)
        self.assertIn('Transition issues', result.failure)

    def test_without_the_reader_no_diagnosis(self):
        flow = FakeWorkflow({'To Do': [T('31', 'Done', 'Done', 'done', available=False)]}, 'To Do')
        result = wf.walk(wf.CLOSE, None, None, status='To Do', category='new', read=flow.read, post=flow.post)
        self.assertFalse(result.ok)
        self.assertIsNone(result.diagnosis)
        self.assertIn('a workflow condition may hide it', result.failure)


class PolicyJsonTest(unittest.TestCase):

    def test_lenient_reading_never_raises(self):
        for data in (None, {}, [], 'x', {'close': 'x', 'resolutions': 3, 'fields': [], 'multi_step': 'yes'}):
            with self.subTest(data=data):
                policy = wf.Policy.from_json(data)
                self.assertTrue(policy.is_default)
        self.assertEqual(wf.Policy.from_json({'jira': 1}).close.mode, 'category')

    def test_strict_parsing(self):
        good = {'close': {'mode': 'transition', 'transition_id': '31', 'transition_name': 'Done'},
                'reopen': {'mode': 'category'},
                'resolutions': {'mitigated': 'Fixed', 'false_p': "Won't Fix"},
                'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}},
                'multi_step': True, 'reference_issue': 'SEC-1234'}
        policy = wf.parse_policy(good)
        self.assertEqual(policy.close.transition_id, '31')
        self.assertTrue(policy.multi_step)
        self.assertEqual(policy.to_json(), {
            'close': {'mode': 'transition', 'transition_id': '31', 'transition_name': 'Done'},
            'resolutions': {'mitigated': 'Fixed', 'false_p': "Won't Fix"},
            'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}},
            'multi_step': True, 'reference_issue': 'SEC-1234'})
        self.assertEqual(wf.parse_policy(policy.to_json()), policy, 'round trip')
        self.assertEqual(wf.parse_policy({}).to_json(), {}, 'the default stores nothing')

    def test_strict_refusals(self):
        bad = [
            ({'close': {'mode': 'sideways'}}, 'mode'),
            ({'close': {'mode': 'transition'}}, 'transition'),
            ({'close': {'mode': 'transition', 'transition_id': '31; drop'}}, 'transition'),
            ({'resolutions': {'fixed_it': 'Done'}}, 'reason'),
            ({'resolutions': {'mitigated': ''}}, 'resolution'),
            ({'resolutions': {'mitigated': 'x' * 300}}, 'resolution'),
            ({'fields': {'bad id!': {'kind': 'string', 'value': 'x'}}}, 'field_id'),
            ({'fields': {'resolution': {'kind': 'string', 'value': 'Done'}}}, 'field_id'),
            ({'fields': {'customfield_1': {'kind': 'date', 'value': 'x'}}}, 'field_kind'),
            ({'fields': {'customfield_1': {'kind': 'string', 'value': 'a\x00b'}}}, 'field_value'),
            ({'fields': {'customfield_1': {'kind': 'number', 'value': 'many'}}}, 'field_value'),
            ({'fields': {f'customfield_{n}': {'kind': 'string', 'value': 'x'} for n in range(30)}}, 'too_many_fields'),
            ({'multi_step': 'perhaps'}, 'multi_step'),
            ({'reference_issue': 'sec-1'}, 'reference_issue'),
            ({'surprise': 1}, 'shape'),
            ('not a dict', 'shape'),
        ]
        for data, code in bad:
            with self.subTest(code=code, data=str(data)[:60]):
                with self.assertRaises(wf.PolicyError) as raised:
                    wf.parse_policy(data)
                self.assertEqual(raised.exception.code, code)

    def test_describe_for_the_audit(self):
        policy = wf.parse_policy({'close': {'mode': 'transition', 'transition_id': '31'},
                                  'resolutions': {'mitigated': 'Fixed'}, 'multi_step': True})
        text = policy.describe()
        self.assertIn('close=transition 31', text)
        self.assertIn('resolutions=mitigated:Fixed', text)
        self.assertIn('multi_step=on', text)
        self.assertEqual(wf.Policy().describe(), 'default')


if __name__ == '__main__':
    unittest.main()
