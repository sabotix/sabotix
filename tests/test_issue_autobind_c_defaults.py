"""ISSUE-AUTOBIND-01 part C: a Product's default and the installation's default issue target (plan §3.1, §5, §7; mock §2).

- Resolution order: the Project's own row, the default of its Product, the installation default, the repository's
  automatic target; a row that offers nothing (disabled, or its connection off) stops the resolution at its layer; a
  default needs no switch; one Product's default never covers another Product's Projects.
- Every reader follows it: `creation_decision` (with the answering row, for the provider fields and the labels),
  `check_target`, `default_target`, `form_targets`, `creation_blockers`, `destinations_for`. `binding_for` is the
  Project's own row only; `binding_count` counts every scope; `jira_policy_for` reads the Project's row, then its
  Product's default, then the installation's, never another Product's.
- The one save path `save_binding(..., scope=)`: validated first, a definite refusal writes nothing, any other answer
  saves with a warning, the audit row is in the same transaction and names the scope, a lost race is a sentence.
- Authority: admin and sec_admin write both defaults, a Project's owner, a maintainer and a developer get 403, a person
  who is not signed in the sign-in redirect; nothing is written and no tracker is asked for a refused request.
- Pages: the two cards, the Project section's chips and inherited sentence (the link only for those who may change it),
  and the issue form's chip. Existing issue links never move; the statement count of a resolution does not grow with
  the number of Projects.
"""
import html
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import sql_counter  # noqa: E402
from tests.integrations.recorder import Answer  # noqa: E402
from tests.intg02c_support import FakeGitLab  # noqa: E402
from tests.intg05_support import gitlab_project  # noqa: E402
from tests.issue_autobind_support import PageCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JSON = {'Accept': 'application/json'}
BASE = '/config/issue-target-default'


def api_path(ref):
    return '/api/v4/projects/' + ref.replace('/', '%2F')


class DefaultsCase(PageCase):
    """The page case (a Project at `ADDRESS` in a Product, a saved GitLab connection, switch on, people of each level)
    with helpers for the default rows."""

    def setUp(self):
        super().setUp()
        from models import User
        for uid, role in (('c-viewer', 'viewer'),):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.people[role] = user
        self.db.session.commit()

    def portfolio_id(self):
        from models.native import NativeProject
        return self.db.session.get(NativeProject, self.project_id).prod_type_id

    def other_portfolio(self, name='Other product'):
        from models.native import NativeProduct
        row = NativeProduct(name=name)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def project_in(self, product_id, name, address=None):
        from models.native import NativeEnvironment, NativeProject
        project = NativeProject(name=name, prod_type_id=product_id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='env', product_id=project.id, source_code_management_uri=address))
        self.db.session.commit()
        return project.id

    def default(self, scope, ref, *, product_type_id=None, connection=None, enabled=True, **fields):
        """A default row written straight to the table (no validation, no audit): for tests about its readers."""
        from models.native import NativeIssueTrackerBinding
        row = NativeIssueTrackerBinding(scope_type=scope, product_type_id=product_type_id,
                                        connection_id=(connection or self.connection).id, target_ref=ref,
                                        enabled=enabled, **fields)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def product_default(self, ref='prod/target', **kwargs):
        return self.default('product', ref, product_type_id=kwargs.pop('product_type_id', self.portfolio_id()),
                            **kwargs)

    def installation_default(self, ref='inst/target', **kwargs):
        return self.default('installation', ref, **kwargs)

    def jira(self):
        return self.make_connection(name='Company Jira', host='jira.example.com', provider='jira', edition='cloud',
                                    auth_kind='basic_email_token')

    def rows(self):
        from models.native import NativeIssueTrackerBinding
        self.db.session.expire_all()
        return [(row.scope_type, row.project_id, row.product_type_id, row.target_ref)
                for row in self.db.session.query(NativeIssueTrackerBinding)
                .order_by(NativeIssueTrackerBinding.id).all()]


class ResolutionOrderTest(DefaultsCase):

    def seen(self, **kwargs):
        resolved = self.resolved(**kwargs)
        target = resolved.offered()
        return resolved.layer, target.ref if target else None, target.source if target else None

    def test_project_then_product_then_installation_then_the_repository(self):
        self.assertEqual(self.seen(), ('automatic', 'grp/app', 'automatic'))
        installation = self.installation_default()
        self.assertEqual(self.seen(), ('installation', 'inst/target', 'installation'))
        product = self.product_default()
        self.assertEqual(self.seen(), ('product', 'prod/target', 'product'))
        own = self.bind('own/target')
        self.assertEqual(self.seen(), ('project', 'own/target', 'binding'))
        for row in (own, product, installation):
            self.db.session.delete(row)
            self.db.session.commit()
        self.assertEqual(self.seen(), ('automatic', 'grp/app', 'automatic'), 'back to the repository')

    def test_a_default_needs_no_switch_and_the_automatic_layer_still_does(self):
        self.auto(False)
        self.assertEqual(self.seen(preview=False), ('none', None, None))
        self.installation_default()
        self.assertEqual(self.seen(preview=False), ('installation', 'inst/target', 'installation'))
        self.product_default()
        self.assertEqual(self.seen(preview=False), ('product', 'prod/target', 'product'))

    def test_a_product_default_covers_its_own_projects_only(self):
        other = self.other_portfolio()
        inside = self.project_in(self.portfolio_id(), 'inside', 'https://gitlab.example.com/grp/inside')
        outside = self.project_in(other, 'outside', 'https://gitlab.example.com/grp/outside')
        self.product_default()
        self.assertEqual(self.resolved(inside).layer, 'product')
        self.assertEqual(self.resolved(outside).layer, 'automatic')
        self.installation_default()
        self.assertEqual(self.resolved(inside).offered().ref, 'prod/target')
        self.assertEqual(self.resolved(outside).layer, 'installation', 'the installation default covers the rest')
        self.assertEqual(self.resolved(outside).offered().ref, 'inst/target')

    def test_a_disabled_own_row_stops_the_resolution_before_any_default(self):
        self.product_default()
        self.installation_default()
        self.bind('own/target', enabled=False)
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem, resolved.offered()), ('project', 'disabled', None))

    def test_a_disabled_product_default_stops_it_too(self):
        self.product_default(enabled=False)
        self.installation_default()
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem, resolved.offered()), ('product', 'default_disabled', None))
        self.assertIsNotNone(resolved.row)

    def test_a_disabled_installation_default_does_not_give_way_to_the_repository(self):
        self.installation_default(enabled=False)
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem, resolved.offered()),
                         ('installation', 'default_disabled', None))

    def test_a_default_whose_connection_is_off_stops_the_resolution(self):
        other = self.make_connection(name='Other GitLab', host='other.example.com', issues=False)
        self.installation_default(connection=other)
        resolved = self.resolved()
        self.assertEqual((resolved.layer, resolved.problem), ('installation', 'default_disabled'))
        other.issues_enabled = True
        other.enabled = False
        self.db.session.commit()
        self.assertEqual(self.resolved().problem, 'default_disabled')

    def test_binding_for_is_the_projects_own_row_and_the_count_covers_every_scope(self):
        from services import issue_binding_service as bindings
        self.product_default()
        self.installation_default()
        self.assertIsNone(bindings.binding_for(self.project_id), 'a default is not the Project\'s row')
        self.assertEqual(bindings.binding_count(self.connection.id), 2)
        self.bind('own/target')
        self.assertEqual(bindings.binding_for(self.project_id).target_ref, 'own/target')
        self.assertEqual(bindings.binding_count(self.connection.id), 3)
        self.assertEqual(bindings.default_binding_for('product', self.portfolio_id()).target_ref, 'prod/target')
        self.assertEqual(bindings.default_binding_for('installation').target_ref, 'inst/target')
        self.assertIsNone(bindings.default_binding_for('product', self.other_portfolio()))
        self.assertIsNone(bindings.default_binding_for('project', self.project_id))


class ReadersFollowTest(DefaultsCase):

    def test_creation_decision_names_the_layer_the_connection_and_the_row(self):
        row = self.product_default('prod/target', labels='team-a')
        decision = self.decision('prod/target')
        self.assertEqual((decision.allowed, decision.reason, decision.layer, decision.connection_id),
                         (True, 'resolved', 'product', self.connection.id))
        self.assertEqual(decision.row.id, row.id, 'the row that answered, for the provider fields and the labels')
        self.assertFalse(self.decision('grp/app').allowed, 'the repository is not offered under a default')
        self.assertEqual(self.decision('grp/app').reason, 'unbound')
        own = self.bind('own/target')
        self.assertEqual((self.decision('own/target').reason, self.decision('own/target').row.id),
                         ('binding', own.id))

    def test_a_default_carries_its_provider_fields_to_the_creation(self):
        from services import issue_binding_service as bindings
        from services.issue_creation_service import issue_fields_for
        jira = self.jira()
        row = self.installation_default('SEC', connection=jira, issue_type_id='10004', issue_type='Bug',
                                        security_level_id='10100', labels='team-a, backend',
                                        priority_map={'Critical': 'Highest', 'High': 'High'})
        decision = self.decision('SEC', tracker_type='jira')
        self.assertEqual((decision.allowed, decision.connection_id, decision.row.id), (True, jira.id, row.id))
        self.assertEqual(bindings.extra_labels(decision.row), ['team-a', 'backend'])
        fields = issue_fields_for(decision.row, {'severity': 'Critical', 'title': 't'}, 1, self.project_id)
        self.assertEqual((fields['issue_type_id'], fields['security_level_id'], fields['priority']),
                         ('10004', '10100', 'Highest'))

    def test_the_other_readers(self):
        from services import issue_binding_service as bindings
        from services import issue_target_service as targets
        self.product_default()
        form = targets.form_targets(self.people['admin'], self.project_id, ['gitlab'])
        self.assertEqual((form['state'], form['layer'], form['target'].ref, form['binding'], form['legacy']),
                         ('binding', 'product', 'prod/target', None, []))
        self.assertEqual(bindings.default_target(self.project_id).ref, 'prod/target')
        self.assertEqual(targets.check_target(self.people['admin'], self.project_id, 'gitlab', 'prod/target').reason,
                         'resolved')
        self.assertFalse(targets.check_target(self.people['admin'], self.project_id, 'gitlab', 'x/y').allowed)
        self.assertEqual(targets.creation_blockers([self.project_id]), {self.project_id: None})

    def test_a_disabled_default_blocks_creation_and_rules_say_why(self):
        from services import issue_binding_service as bindings
        from services import issue_target_service as targets
        self.product_default(enabled=False)
        self.assertEqual(targets.creation_blockers([self.project_id]),
                         {self.project_id: targets.BLOCKED_NO_TARGET})
        decision = self.decision('prod/target')
        self.assertEqual((decision.allowed, decision.reason, decision.layer, decision.problem),
                         (False, 'disabled', 'product', 'default_disabled'))
        self.assertIsNone(bindings.default_target(self.project_id))
        usable, refused = self.destinations()
        self.assertEqual((usable, refused), ({}, {self.project_id: 'binding_disabled'}))
        form = targets.form_targets(self.people['admin'], self.project_id, ['gitlab'])
        self.assertEqual((form['state'], form['target'], form['legacy']), ('disabled', None, []))

    def test_issue_rules_send_the_projects_of_a_product_to_its_default(self):
        other = self.other_portfolio()
        outside = self.project_in(other, 'outside', 'https://gitlab.example.com/grp/outside')
        self.product_default()
        usable, refused = self.destinations([self.project_id, outside])
        self.assertEqual(refused, {})
        self.assertEqual((usable[self.project_id].project_ref, usable[self.project_id].connection_id),
                         ('prod/target', self.connection.id))
        self.assertEqual(usable[outside].project_ref, 'grp/outside', 'another Product keeps the repository')

    def test_binding_only_accepts_a_default_and_still_refuses_the_bridge(self):
        from services.issue_creation_service import binding_only
        self.installation_default()
        self.assertTrue(binding_only(self.decision('inst/target')).allowed)
        self.assertFalse(binding_only(self.decision('grp/app')).allowed)

    def test_jira_policy_reads_the_row_then_its_product_then_the_installation(self):
        from services.issue_binding_service import jira_policy_for
        jira = self.jira()
        other = self.other_portfolio()
        outsider = self.project_in(other, 'outsider')
        self.assertFalse(jira_policy_for(jira.id, 'SEC', project_id=self.project_id).multi_step)
        self.installation_default('SEC', connection=jira, state_names={'jira': {'multi_step': True}})
        self.assertTrue(jira_policy_for(jira.id, 'SEC', project_id=self.project_id).multi_step)
        self.assertTrue(jira_policy_for(jira.id, 'sec', project_id=outsider).multi_step, 'the key is read by case')
        self.assertFalse(jira_policy_for(jira.id, 'OPS', project_id=self.project_id).multi_step, 'another key')
        product = self.product_default('SEC', connection=jira, state_names={'jira': {'reference_issue': 'SEC-1'}})
        self.assertEqual(jira_policy_for(jira.id, 'SEC', project_id=self.project_id).reference_issue, 'SEC-1')
        self.assertFalse(jira_policy_for(jira.id, 'SEC', project_id=self.project_id).multi_step)
        self.assertIsNone(jira_policy_for(jira.id, 'SEC', project_id=outsider).reference_issue,
                          "another Product's default is never read")
        self.bind('SEC', connection=jira)
        policy = jira_policy_for(jira.id, 'SEC', project_id=self.project_id)
        self.assertEqual((policy.reference_issue, policy.multi_step), (None, False),
                         "the Project's own row governs, with or without a policy of its own")
        self.assertIsNotNone(product)

    def test_the_statement_count_does_not_grow_with_the_number_of_projects(self):
        from services import issue_target_service as targets
        other = self.other_portfolio()
        extra = [self.project_in(self.portfolio_id() if n % 2 else other, f'p{n}',
                                 f'https://gitlab.example.com/grp/p{n}') for n in range(5)]
        targets.resolve_targets([self.project_id])          # warm the settings cache

        def count(ids):
            self.db.session.expire_all()
            with sql_counter.statements(self.db.engine) as seen:
                result = targets.resolve_targets(ids)
            return len(seen), result
        # Measured (VM, 2026-10-25): with no row 5 (the rows, the addresses twice, the connections), as in part A; every
        # Project covered by the installation default 1 (the rows alone); with a Product default 2 (the rows, then the
        # Product of each Project without a row of its own).
        for label, setup, ceiling in (('no default', lambda: None, 5),
                                      ('installation default', self.installation_default, 1),
                                      ('product default', self.product_default, 2)):
            setup()
            with self.subTest(label):
                one, _ = count([self.project_id])
                many, result = count([self.project_id] + extra)
                self.assertEqual(one, many)
                self.assertLessEqual(many, ceiling)
                self.assertEqual(len(result), 6)


class SavePathTest(DefaultsCase):

    @staticmethod
    def ok(connection, ref, **kwargs):
        from services.issue_binding_service import TargetValidation
        return TargetValidation(ok=True, reason='ok', message='ok')

    @staticmethod
    def refuse(connection, ref, **kwargs):
        from services.integrations import errors
        from services.issue_binding_service import TargetValidation
        return TargetValidation(ok=False, reason='target_missing', error_class=errors.TARGET_MISSING, message='gone')

    @staticmethod
    def unreachable(connection, ref, **kwargs):
        from services.integrations import errors
        from services.issue_binding_service import TargetValidation
        return TargetValidation(ok=False, reason='transient', error_class=errors.TRANSIENT, message='timeout')

    def save(self, scope, ref='prod/target', *, validator=None, product_type_id=None, connection=None):
        from services import issue_binding_service as bindings
        from utils.audit import human_actor
        return bindings.save_binding(None, (connection or self.connection).id, ref, scope=scope,
                                     product_type_id=product_type_id, validator=validator or self.ok,
                                     actor=human_actor(self.people['admin']))

    def test_a_product_default_is_created_then_changed_and_audited_with_its_scope(self):
        portfolio = self.portfolio_id()
        row, validation, created = self.save('product', product_type_id=portfolio)
        self.assertTrue(created and validation.ok)
        self.assertEqual((row.scope_type, row.project_id, row.product_type_id, row.target_ref),
                         ('product', None, portfolio, 'prod/target'))
        row, _validation, created = self.save('product', 'prod/other', product_type_id=portfolio)
        self.assertFalse(created)
        self.assertEqual(self.rows(), [('product', None, portfolio, 'prod/other')])
        audits = self.binding_audits()
        self.assertEqual([action for action, _detail in audits], ['issue_binding_create', 'issue_binding_update'])
        self.assertIn(f'scope: product, default of product #{portfolio}', audits[0][1])
        self.assertNotIn('project #', audits[0][1])

    def test_the_installation_default_is_one_row(self):
        self.save('installation', 'inst/one')
        self.save('installation', 'inst/two')
        self.assertEqual(self.rows(), [('installation', None, None, 'inst/two')])
        self.assertIn('scope: installation', self.binding_audits()[0][1])

    def test_a_definite_refusal_writes_nothing(self):
        from services.issue_binding_service import BindingRefused
        with self.assertRaises(BindingRefused):
            self.save('installation', validator=self.refuse)
        self.assertEqual((self.rows(), self.binding_audits()), ([], []))

    def test_a_tracker_that_could_not_be_asked_saves_with_a_warning(self):
        row, validation, created = self.save('product', product_type_id=self.portfolio_id(),
                                             validator=self.unreachable)
        self.assertTrue(created)
        self.assertFalse(validation.ok)
        self.assertEqual(row.last_validation_error_class, 'transient')
        self.assertIn('validation transient', self.binding_audits()[0][1])

    def test_an_unknown_product_or_scope_is_refused_before_the_tracker_is_asked(self):
        from services.issue_binding_service import BindingInputError
        asked = []

        def validator(connection, ref, **kwargs):
            asked.append(ref)
            return self.ok(connection, ref)
        for kwargs in ({'scope': 'product', 'product_type_id': 999999}, {'scope': 'product', 'product_type_id': None},
                       {'scope': 'bogus'}):
            with self.subTest(kwargs), self.assertRaises(BindingInputError):
                self.save(kwargs.pop('scope'), validator=validator, **kwargs)
        self.assertEqual((asked, self.rows()), ([], []))

    def test_a_lost_race_is_a_sentence_and_leaves_one_row(self):
        from services import issue_binding_service as bindings
        from unittest.mock import patch
        self.installation_default('inst/first')
        with patch.object(bindings, 'default_binding_for', return_value=None):
            with self.assertRaises(bindings.BindingInputError) as caught:
                self.save('installation', 'inst/second')
        self.assertIn('Someone saved this target a moment ago', caught.exception.user_message())
        self.db.session.rollback()
        self.assertEqual(self.rows(), [('installation', None, None, 'inst/first')])
        self.assertEqual(self.binding_audits(), [])

    def test_delete_takes_the_one_row_of_its_scope_and_audits_it(self):
        from services import issue_binding_service as bindings
        portfolio = self.portfolio_id()
        self.product_default()
        self.installation_default()
        self.bind('own/target')
        self.assertFalse(bindings.delete_binding(None, scope='product', product_type_id=self.other_portfolio()))
        self.assertTrue(bindings.delete_binding(None, scope='product', product_type_id=portfolio))
        self.assertFalse(bindings.delete_binding(None, scope='product', product_type_id=portfolio))
        self.assertEqual([row[0] for row in self.rows()], ['installation', 'project'])
        self.assertTrue(bindings.delete_binding(None, scope='installation'))
        self.assertEqual([row[0] for row in self.rows()], ['project'])
        self.assertEqual([action for action, _detail in self.binding_audits()],
                         ['issue_binding_delete', 'issue_binding_delete'])

    def test_a_projects_own_save_is_what_it_was(self):
        from services import issue_binding_service as bindings
        row, _validation, created = bindings.save_binding(self.project_id, self.connection.id, 'own/target',
                                                          validator=self.ok)
        self.assertTrue(created)
        self.assertEqual((row.scope_type, row.project_id, row.product_type_id), ('project', self.project_id, None))
        self.assertTrue(self.binding_audits()[0][1].startswith(f'project #{self.project_id}:'))


class AuthorityTest(DefaultsCase):

    def endpoints(self):
        portfolio = self.portfolio_id()
        return [('installation', f'{BASE}/installation'), ('installation', f'{BASE}/installation/validate'),
                ('installation', f'{BASE}/installation/delete'), ('product', f'{BASE}/product/{portfolio}'),
                ('product', f'{BASE}/product/{portfolio}/validate'), ('product', f'{BASE}/product/{portfolio}/delete')]

    def post(self, who, path, **form):
        data = {'binding_connection_id': str(self.connection.id), 'binding_target_ref': 'grp/app',
                'binding_enabled': '1'}
        data.update(form)
        if who is None:
            return self.app.test_client().post(path, data=data)
        return self.client_for(self.people[who]).post(path, data=data, headers=JSON)

    def test_a_project_owner_a_maintainer_a_developer_and_a_viewer_get_403_and_nothing_happens(self):
        self.product_default('keep/me')
        before = self.rows()
        for who in ('owner', 'maintainer', 'developer', 'viewer'):
            for _scope, path in self.endpoints():
                response = self.post(who, path)
                self.assertEqual(response.status_code, 403, (who, path))
                self.assertFalse(response.get_json()['ok'], (who, path))
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.rec.calls, [], 'no tracker was asked')
        self.assertEqual(self.binding_audits(), [])

    def test_the_plain_403_page_without_script(self):
        client = self.client_for(self.people['owner'])
        response = client.post(f'{BASE}/installation', data={'binding_target_ref': 'x/y'})
        self.assertEqual(response.status_code, 403)

    def test_nobody_signed_in_is_sent_to_sign_in(self):
        for _scope, path in self.endpoints():
            response = self.post(None, path)
            self.assertIn(response.status_code, (302, 401), path)
        self.assertEqual(self.rows(), [])

    def test_admin_and_sec_admin_save_both_defaults(self):
        portfolio = self.portfolio_id()
        for who, ref in (('admin', 'adm/one'), ('sec_admin', 'sec/one')):
            for scope, path in (('installation', f'{BASE}/installation'), ('product', f'{BASE}/product/{portfolio}')):
                self.rec.on('GET', api_path(ref), gitlab_project())
                response = self.post(who, path, binding_target_ref=ref)
                self.assertEqual(response.status_code, 200, (who, scope))
                body = response.get_json()
                self.assertTrue(body['ok'], (who, scope))
                self.assertIn('Default target', body['message'])
                self.assertIn(f'data-default-scope="{scope}"', body['html'])
        self.assertEqual(sorted(self.rows()), [('installation', None, None, 'sec/one'),
                                               ('product', None, portfolio, 'sec/one')])

    def test_an_unknown_product_is_a_404_for_the_staff(self):
        for suffix in ('', '/validate', '/delete'):
            self.assertEqual(self.post('admin', f'{BASE}/product/999999{suffix}').status_code, 404, suffix)
        self.assertEqual(self.rows(), [])

    def test_the_form_never_names_the_subject(self):
        """The Product is the URL's, and the connection is a saved one: a posted project or product id is not read."""
        portfolio = self.portfolio_id()
        other = self.other_portfolio()
        self.rec.on('GET', api_path('grp/app'), gitlab_project())
        response = self.post('admin', f'{BASE}/product/{portfolio}', binding_product_type_id=str(other),
                             binding_project_id=str(self.project_id), scope_type='installation')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.rows(), [('product', None, portfolio, 'grp/app')])
        response = self.post('admin', f'{BASE}/installation', binding_connection_id='999999')
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(self.rows()), 1)

    def test_a_definite_refusal_is_a_422_that_saves_nothing_and_says_it_without_the_trackers_words(self):
        self.rec.on('GET', api_path('grp/app'), Answer(404, {'message': '404 Project Not Found: private words'}))
        response = self.post('admin', f'{BASE}/installation')
        self.assertEqual(response.status_code, 422)
        body = response.get_json()
        self.assertIn('data-binding-validation="target_missing"', body['html'])
        self.assertNotIn('private words', body['html'] + body['message'])
        self.assertEqual((self.rows(), self.binding_audits()), ([], []))

    def test_validate_asks_the_tracker_and_stores_nothing_for_an_unsaved_target(self):
        self.rec.on('GET', api_path('grp/app'), gitlab_project())
        response = self.post('sec_admin', f'{BASE}/installation/validate')
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-binding-validation="ok"', response.get_json()['html'])
        self.assertEqual((self.rows(), self.binding_audits()), ([], []))

    def test_delete_removes_the_row_and_says_when_there_is_none(self):
        self.installation_default()
        response = self.post('admin', f'{BASE}/installation/delete')
        self.assertTrue(response.get_json()['ok'])
        self.assertEqual(self.rows(), [])
        self.assertIn('issue_binding_delete', [a for a, _d in self.binding_audits()])
        response = self.post('admin', f'{BASE}/installation/delete')
        self.assertFalse(response.get_json()['ok'])
        self.assertIn('There is no default target to remove.', response.get_json()['message'])

    def test_without_script_a_flash_and_the_page_that_holds_the_card(self):
        portfolio = self.portfolio_id()
        self.rec.on('GET', api_path('grp/app'), gitlab_project())
        client = self.client_for(self.people['admin'])
        response = client.post(f'{BASE}/installation', data={
            'binding_connection_id': str(self.connection.id), 'binding_target_ref': 'grp/app',
            'binding_enabled': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/connected-features#issue-target-default'))
        self.assertEqual(self.flashes(client)[0][0], 'success')
        self.rec.on('GET', api_path('grp/app'), gitlab_project())
        response = client.post(f'{BASE}/product/{portfolio}', data={
            'binding_connection_id': str(self.connection.id), 'binding_target_ref': 'grp/app',
            'binding_enabled': '1'})
        self.assertTrue(response.headers['Location'].endswith(f'/product/{portfolio}#issue-target-default'))


class PagesTest(DefaultsCase):

    def get(self, who, path):
        response = self.client_for(self.people[who]).get(path)
        return response.status_code, html.unescape(response.get_data(as_text=True))

    def project_section(self, who):
        status, page = self.get(who, f'/project/{self.project_id}')
        self.assertEqual(status, 200, who)
        start = page.index('data-issue-binding-section')
        end = page.index('id="issueBindingForm"') if 'id="issueBindingForm"' in page else len(page)
        return page[start:end]

    @staticmethod
    def chip(section):
        title = section[:section.index('</h6>')]
        return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', title)).strip()

    def test_the_installation_card_is_on_connected_features_for_the_two_roles(self):
        for who in ('admin', 'sec_admin'):
            status, page = self.get(who, '/config/connected-features')
            self.assertEqual(status, 200, who)
            self.assertIn('data-default-scope="installation"', page, who)
            self.assertIn('Installation default issue target', page, who)
            self.assertIn(f'action="{BASE}/installation"', page, who)
            self.assertRegex(page, r'<form id="issueBindingForm"[^>]*data-issue-binding-form')
            tag = re.search(r'<[^>]*name="binding_target_ref"[^>]*>', page).group(0)
            self.assertIn('form="issueBindingForm"', tag, who)
            self.assertIn('Not set', page)
        status, page = self.get('owner', '/config/connected-features')
        self.assertNotIn('data-default-scope', page)

    def test_the_product_card_is_in_the_product_settings_window_for_the_two_roles(self):
        portfolio = self.portfolio_id()
        for who in ('admin', 'sec_admin'):
            status, page = self.get(who, f'/product/{portfolio}')
            self.assertEqual(status, 200, who)
            self.assertIn('data-default-scope="product"', page, who)
            self.assertIn('Default issue target for this Product', page, who)
            self.assertIn(f'action="{BASE}/product/{portfolio}"', page, who)
            self.assertIn('id="issue-target-default"', page, who)
        status, page = self.get('owner', f'/product/{portfolio}')
        self.assertNotIn('data-default-scope', page, 'a Project owner does not write a Product default')
        self.assertNotIn('issueBindingForm', page)

    def test_a_saved_card_shows_its_target_and_who_inherits_it(self):
        from models.native import NativeIssueTrackerBinding
        other = self.other_portfolio()
        self.project_in(self.portfolio_id(), 'second-inheritor')
        self.project_in(other, 'elsewhere')
        self.product_default('prod/target', labels='')
        with_own = self.project_in(self.portfolio_id(), 'with-own')
        self.db.session.add(NativeIssueTrackerBinding(project_id=with_own, connection_id=self.connection.id,
                                                      target_ref='own/one'))
        self.db.session.commit()
        status, page = self.get('admin', f'/product/{self.portfolio_id()}')
        card = page[page.index('data-default-scope="product"'):]
        self.assertIn('prod/target', card)
        self.assertIn('data-default-inheritance', card)
        self.assertIn('intg02c-project', card)
        self.assertIn('second-inheritor', card)
        self.assertNotIn('elsewhere', page, "another Product's Project is not listed")
        self.assertNotIn('with-own', card[card.index('data-default-inheritance'):][:600].split('(')[0])
        self.assertIn('1 project has a target of its own', card)
        self.assertIn('Remove default', card)

    def test_the_project_section_says_from_product_default_with_the_inherited_sentence(self):
        portfolio = self.portfolio_id()
        self.product_default('prod/target')
        for who in ('owner', 'maintainer', 'sec_admin', 'admin'):
            section = self.project_section(who)
            self.assertEqual(self.chip(section).count('From Product default'), 1, who)
            self.assertIn('data-resolved-layer="product"', section, who)
            self.assertRegex(section, r'data-resolved-ref>prod/target</code>', who)
            self.assertIn('Inherited from the default of Product intg02c portfolio.', section, who)
            self.assertNotIn('Automatic from the repository address', self.chip(section), who)
        self.assertIn(f'/product/{portfolio}#issue-target-default', self.project_section('admin'))
        self.assertIn('Change on the Product page', self.project_section('sec_admin'))
        self.assertNotIn('data-inherited-change', self.project_section('owner'), 'only the staff may change a default')
        self.assertNotIn('data-inherited-change', self.project_section('maintainer'))
        owner = self.project_section('owner')
        self.assertIn('Choose a different target for this project', owner)
        self.assertIn('data-binding-fold', owner)
        self.assertNotIn('name="binding_target_ref"', self.project_section('maintainer'), 'a maintainer reads only')

    def test_the_project_section_says_from_installation_default(self):
        self.installation_default('inst/target')
        section = self.project_section('admin')
        self.assertIn('From installation default', self.chip(section))
        self.assertIn('data-resolved-layer="installation"', section)
        self.assertRegex(section, r'data-resolved-ref>inst/target</code>')
        self.assertIn('Inherited from the installation default', section)
        self.assertIn('/config/connected-features#issue-target-default', section)
        self.assertNotIn('data-inherited-change', self.project_section('owner'))

    def test_a_disabled_default_is_said_and_the_form_is_open(self):
        self.product_default('prod/target', enabled=False)
        section = self.project_section('owner')
        self.assertIn('From Product default', self.chip(section))
        self.assertIn('data-resolved-problem="default_disabled"', section)
        self.assertIn('The default issue target this project inherits is disabled', section)
        self.assertNotIn('data-resolved-ref', section)
        self.assertNotIn('data-binding-fold', section)

    def test_the_projects_own_choice_replaces_the_inherited_text(self):
        self.product_default('prod/target')
        self.bind('own/target')
        section = self.project_section('owner')
        self.assertNotIn('From Product default', self.chip(section))
        self.assertNotIn('data-inherited-from', section)
        self.assertIn('own/target', section)

    def test_the_issue_form_names_the_layer(self):
        finding_id = self.finding()
        self.product_default('prod/target')
        status, page = self.get('admin', f'/finding/{finding_id}')
        self.assertEqual(status, 200)
        self.assertIn('data-issue-target-state="binding"', page)
        self.assertIn('From Product default', page)
        self.assertIn('name="issue_target" value="gitlab::prod/target"', page)
        self.assertNotIn('Bound target', page)

    def test_the_card_markup_follows_the_rules(self):
        for name in ('issue_target_defaults/_card.html', 'projects/_issue_binding_fields.html',
                     'projects/_issue_binding_validation.html'):
            source = (ROOT / 'templates' / name).read_text()
            self.assertNotIn('<script', source, name)
            self.assertNotRegex(source, r'\son[a-z]+=', name)
            self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b', name)

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        files = [ROOT / 'templates' / name for name in (
            'issue_target_defaults/_card.html', 'projects/_issue_binding_fields.html',
            'projects/_issue_binding_validation.html', 'projects/_issue_tracker_binding.html')]
        self.assertEqual(i18n_lint.lint_files(files), [])


class FormThroughADefaultTest(DefaultsCase):
    """A person's own creation on a Project that inherits a default: the server reads the resolution, so the issue opens
    in the default's target through the default's connection, and nowhere else."""

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.update({'grp/app', 'prod/target', 'inst/target', 'other/team'})

    def post(self, who, finding_id, **form):
        client = self.client_for(self.people[who])
        data = {'title': 'T', 'description': 'B'}
        data.update(form)
        return client, client.post(f'/finding/{finding_id}/issue', data=data)

    def created(self):
        return [r for r in self.gitlab.requests if r[0] == 'POST']

    def test_the_issue_opens_in_the_products_default_through_its_connection(self):
        self.product_default('prod/target')
        fid = self.finding()
        self.post('developer', fid, issue_target='gitlab::prod/target')
        (create,) = self.created()
        self.assertIn('/projects/prod%2Ftarget/issues', create[1])
        link = self.link_of(fid)
        self.assertEqual((link.tracker_project_ref, link.connection_id), ('prod/target', self.connection.id))

    def test_the_repository_and_a_typed_target_are_refused_under_a_default(self):
        self.installation_default('inst/target')
        for who in ('developer', 'owner', 'sec_admin', 'admin'):
            fid = self.finding(f'by {who}')
            for target in ('gitlab::grp/app', 'gitlab::other/team'):
                client, response = self.post(who, fid, issue_target=target)
                self.assertEqual(response.status_code, 302, (who, target))
                self.assertIsNone(self.link_of(fid), (who, target))
        self.assertEqual(self.created(), [])

    def test_a_disabled_default_opens_nothing(self):
        self.product_default('prod/target', enabled=False)
        fid = self.finding()
        self.post('owner', fid, issue_target='gitlab::prod/target')
        self.assertEqual(self.created(), [])
        self.assertIsNone(self.link_of(fid))


class ExistingLinksNeverMoveTest(DefaultsCase):

    def snapshot(self, link_id):
        from models.dashboard import IssueLink
        self.db.session.expire_all()
        row = self.db.session.get(IssueLink, link_id)
        return row.connection_id, row.tracker_project_ref, row.issue_number, row.link_state

    def test_setting_changing_and_removing_a_default_leaves_every_link_where_it_was(self):
        from models.dashboard import IssueLink
        finding_id = self.finding('old')
        link_id = self.link(finding_id, project_ref='grp/app')
        self.db.session.get(IssueLink, link_id).connection_id = self.connection.id
        self.db.session.commit()
        before = self.snapshot(link_id)
        portfolio = self.portfolio_id()
        from services import issue_binding_service as bindings
        ok = SavePathTest.ok
        bindings.save_binding(None, self.connection.id, 'prod/one', scope='product', product_type_id=portfolio,
                              validator=ok)
        self.assertEqual(self.resolved().offered().ref, 'prod/one')
        self.assertEqual(self.snapshot(link_id), before)
        bindings.save_binding(None, self.connection.id, 'inst/one', scope='installation', validator=ok)
        bindings.save_binding(None, self.connection.id, 'prod/two', scope='product', product_type_id=portfolio,
                              validator=ok)
        self.assertEqual(self.snapshot(link_id), before)
        bindings.delete_binding(None, scope='product', product_type_id=portfolio)
        self.assertEqual(self.resolved().offered().ref, 'inst/one')
        bindings.delete_binding(None, scope='installation')
        self.assertEqual(self.resolved().offered().ref, 'grp/app')
        self.assertEqual(self.snapshot(link_id), before, 'the link never read the resolution')


if __name__ == '__main__':
    unittest.main()
