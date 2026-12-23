"""AUDIT-ACCESS-ENGINE: a Project's access grants and a prioritization engine edit leave an audit row.

- The four Project access routes (`add_product_user`, `add_product_team`, `delete_product_user`,
  `delete_product_team`) wrote nothing to the audit log, although the Product Type twins did. Each request now
  commits its grant or revoke and exactly one audit row (named actor, project, grantee, level) in one transaction.
- The grant routes took `access_level`, `user_id` and `team_id` unchecked. A level outside `ACCESS_LEVELS`, a user that
  does not exist or has a read-only role, and a team id that is not a number or not a team are refused with a flash
  and nothing is written (not even for the other people of the same request).
- `edit_prioritization_engine` changed weights, thresholds and the default engine with no audit row.
- The prioritization engines page's `set_default` action switched the default engine (and re-scored every product)
  with no audit row. It now commits the switch and one `set_default_prioritization_engine` row together, and an
  unknown or non-numeric engine id is refused without touching the current default.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

ENGINE_FORM = {
    'name': 'Audit engine', 'description': '',
    'w_severity': '30', 'w_exploit': '20', 'w_criticality': '15', 'w_data_classification': '10',
    'w_compliance': '10', 'w_environment': '5', 'w_has_auth': '5', 'w_ext': '3', 'w_net': '2',
    't_urgent': '800', 't_needs_action': '500', 't_medium': '250',
}


class _AuditTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["FLASK_SECRET_KEY"] = "test-secret"
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import NativeAppUser, NativeProduct, NativeProject, NativeTeam
        self.db = db
        self.admin = User(id='audit-admin', name='Audit Admin', email='audit-admin@example.test')
        self.admin.role = 'admin'
        self.member = User(id='audit-dev', name='Audit Dev', email='audit-dev@example.test')
        self.member.role = 'user'
        self.other = User(id='audit-other', name='Audit Other', email='audit-other@example.test')
        self.other.role = 'user'
        self.manager = User(id='audit-manager', name='Audit Manager', email='audit-manager@example.test')
        self.manager.role = 'manager'
        db.session.add_all([self.admin, self.member, self.other, self.manager])
        db.session.add(NativeAppUser(email=self.admin.email, first_name='a', last_name='', username='audit-admin'))
        self.portfolio = NativeProduct(id=9400, name='Audit Portfolio')
        db.session.add(self.portfolio)
        db.session.flush()
        self.project = NativeProject(id=9401, name='audit-project', prod_type_id=9400)
        self.team = NativeTeam(id=9402, name='Audit Team')
        db.session.add_all([self.project, self.team])
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def audit_rows(self, *actions):
        from models.dashboard import AuditLog
        self.db.session.rollback()
        self.db.session.expire_all()
        query = self.db.session.query(AuditLog)
        if actions:
            query = query.filter(AuditLog.action.in_(actions))
        return query.order_by(AuditLog.id).all()

    def flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _, message in sess.pop('_flashes', [])]


class ProjectAccessAuditTest(_AuditTest):

    ACTIONS = ('grant_project_user', 'grant_project_team', 'revoke_project_user', 'revoke_project_team')

    @property
    def users_url(self):
        return f'/config/products/{self.project.id}/access/users'

    @property
    def teams_url(self):
        return f'/config/products/{self.project.id}/access/teams'

    def members(self):
        from models.native import NativeProjectMember
        self.db.session.rollback()
        self.db.session.expire_all()
        return {(m.user_id, m.access_level) for m in self.db.session.query(NativeProjectMember).all()}

    def team_links(self):
        from models.native import NativeProjectTeam
        self.db.session.rollback()
        self.db.session.expire_all()
        return {(t.team_id, t.access_level) for t in self.db.session.query(NativeProjectTeam).all()}

    def assert_actor_and_project(self, row):
        self.assertEqual((row.user_id, row.user_name, row.user_email, row.user_role, row.actor_type),
                         (self.admin.id, 'Audit Admin', self.admin.email, 'admin', 'human'))
        self.assertEqual(row.target_id, str(self.project.id))
        self.assertIn('audit-project', row.detail)

    def test_granting_users_writes_one_row_naming_actor_project_users_and_level(self):
        res = self.client.post(self.users_url, data={'user_id': [self.member.id, self.other.id],
                                                     'access_level': 'maintainer'})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.members(), {(self.member.id, 'maintainer'), (self.other.id, 'maintainer')})
        rows = self.audit_rows()
        self.assertEqual([r.action for r in rows], ['grant_project_user'])
        row = rows[0]
        self.assert_actor_and_project(row)
        self.assertEqual(row.target_type, 'project_member')
        for text in ('maintainer', self.member.id, self.other.id, '2 user(s)'):
            self.assertIn(text, row.detail)

    def test_changing_a_level_says_what_it_was(self):
        self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'viewer'})
        self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'owner'})
        rows = self.audit_rows('grant_project_user')
        self.assertEqual(len(rows), 2)
        self.assertIn('owner', rows[1].detail)
        self.assertIn('was viewer', rows[1].detail)
        self.assertEqual(self.members(), {(self.member.id, 'owner')})

    def test_granting_a_team_writes_one_row(self):
        res = self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'developer'})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.team_links(), {(self.team.id, 'developer')})
        rows = self.audit_rows()
        self.assertEqual([r.action for r in rows], ['grant_project_team'])
        self.assert_actor_and_project(rows[0])
        self.assertEqual(rows[0].target_type, 'project_team')
        for text in ('developer', str(self.team.id), 'Audit Team'):
            self.assertIn(text, rows[0].detail)

    def test_revoking_a_user_writes_one_row(self):
        self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'owner'})
        res = self.client.post(f'{self.users_url}/{self.member.id}/delete')
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.members(), set())
        rows = self.audit_rows('revoke_project_user')
        self.assertEqual(len(rows), 1)
        self.assert_actor_and_project(rows[0])
        self.assertEqual(rows[0].target_type, 'project_member')
        self.assertIn(self.member.id, rows[0].detail)
        self.assertIn('owner', rows[0].detail)

    def test_revoking_a_team_writes_one_row(self):
        self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'maintainer'})
        res = self.client.post(f'{self.teams_url}/{self.team.id}/delete')
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.team_links(), set())
        rows = self.audit_rows('revoke_project_team')
        self.assertEqual(len(rows), 1)
        self.assert_actor_and_project(rows[0])
        self.assertEqual(rows[0].target_type, 'project_team')
        self.assertIn(str(self.team.id), rows[0].detail)
        self.assertIn('maintainer', rows[0].detail)

    def test_revoking_what_does_not_exist_writes_nothing(self):
        self.client.post(f'{self.users_url}/nobody/delete')
        self.client.post(f'{self.teams_url}/{self.team.id}/delete')
        self.assertEqual(self.audit_rows(*self.ACTIONS), [])

    def test_the_grant_and_its_audit_row_stand_or_fall_together(self):
        """An audit row that cannot be written takes the grant with it."""
        def broken_stage(*args, **kwargs):
            raise RuntimeError('audit insert failed')

        with patch('routes.config.log_action', broken_stage):
            with self.assertRaises(RuntimeError):
                self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'viewer'})
            with self.assertRaises(RuntimeError):
                self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'viewer'})
        self.assertEqual(self.members(), set())
        self.assertEqual(self.team_links(), set())

    def test_a_bad_access_level_is_refused_and_nothing_is_written(self):
        for level in ('superuser', '', 'OWNER', 'owner; DROP TABLE x'):
            with self.subTest(level=level):
                self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': level})
                self.assertIn('Choose a valid access level.', self.flashes())
                self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': level})
                self.assertIn('Choose a valid access level.', self.flashes())
        self.assertEqual(self.members(), set())
        self.assertEqual(self.team_links(), set())
        self.assertEqual(self.audit_rows(*self.ACTIONS), [])

    def test_a_missing_user_is_refused_and_nobody_in_the_request_is_granted(self):
        for ids in (['no-such-user'], [self.member.id, 'no-such-user'], [''], ['x' * 101]):
            with self.subTest(ids=ids):
                self.client.post(self.users_url, data={'user_id': ids, 'access_level': 'viewer'})
                self.assertIn('The selected user does not exist.', self.flashes())
        self.assertEqual(self.members(), set())
        self.assertEqual(self.audit_rows(*self.ACTIONS), [])

    def test_a_read_only_user_is_refused_and_nobody_in_the_request_is_granted(self):
        self.client.post(self.users_url, data={'user_id': [self.member.id, self.manager.id], 'access_level': 'viewer'})
        self.assertEqual(self.flashes(), ['Audit Manager has a read-only role and cannot be given access.'])
        self.assertEqual(self.members(), set())
        self.assertEqual(self.audit_rows(*self.ACTIONS), [])

    def test_a_bad_team_id_is_refused_and_nothing_is_written(self):
        for team_id in ('abc', '1.5', '-1', '0', '99999999999', '9999', '1; DROP TABLE x'):
            with self.subTest(team_id=team_id):
                self.client.post(self.teams_url, data={'team_id': team_id, 'access_level': 'viewer'})
                self.assertIn('The selected team does not exist.', self.flashes())
        self.assertEqual(self.team_links(), set())
        self.assertEqual(self.audit_rows(*self.ACTIONS), [])

    def test_missing_ids_keep_their_existing_messages(self):
        self.client.post(self.users_url, data={'access_level': 'viewer'})
        self.assertIn('User required.', self.flashes())
        self.client.post(self.teams_url, data={'access_level': 'viewer'})
        self.assertIn('Team required.', self.flashes())
        self.assertEqual(self.audit_rows(*self.ACTIONS), [])

    def test_a_person_without_ownership_changes_and_audits_nothing(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.member.id
            sess['_fresh'] = True
        self.client.post(self.users_url, data={'user_id': self.other.id, 'access_level': 'viewer'})
        self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'viewer'})
        self.assertEqual(self.members(), set())
        self.assertEqual(self.team_links(), set())
        self.assertEqual(self.audit_rows(*self.ACTIONS), [])


class PrioritizationEngineEditAuditTest(_AuditTest):

    LIST_URL = '/config/prioritization-engines'

    def make_engine(self):
        from models.native import NativePrioritizationEngine
        self.client.post(self.LIST_URL, data={**ENGINE_FORM, 'action': 'create'})
        self.db.session.expire_all()
        return self.db.session.query(NativePrioritizationEngine).filter_by(name='Audit engine').one().id

    def edit(self, engine_id, **overrides):
        data = {**ENGINE_FORM, 'assignment_scope': 'product', **overrides}
        with patch('utils.priority_recompute.trigger_priority_recompute'), \
                patch('utils.priority_recompute.trigger_priority_recompute_all_products'):
            return self.client.post(f'{self.LIST_URL}/{engine_id}/edit', data=data)

    def test_an_edit_writes_one_row_with_old_and_new_values(self):
        engine_id = self.make_engine()
        res = self.edit(engine_id, name='Renamed engine', w_severity='32', w_net='0', t_urgent='900',
                        assignment_scope='all')
        self.assertEqual(res.status_code, 302, res.get_data(as_text=True)[:500])
        rows = self.audit_rows('update_prioritization_engine')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.user_id, row.actor_type, row.target_type, row.target_id),
                         (self.admin.id, 'human', 'prioritization_engine', str(engine_id)))
        for text in ("name 'Audit engine' -> 'Renamed engine'",
                     'weights.severity 30 -> 32', 'weights.internet_accessible 2 -> 0',
                     'risk_thresholds.urgent 800 -> 900', 'is_default False -> True'):
            self.assertIn(text, row.detail)
        self.assertNotIn('weights.exploitability', row.detail)

    def test_the_assignments_are_in_the_row(self):
        engine_id = self.make_engine()
        self.edit(engine_id, products=[str(self.portfolio.id)])
        self.edit(engine_id, assignment_scope='project', projects=[str(self.project.id)])
        rows = self.audit_rows('update_prioritization_engine')
        self.assertEqual(len(rows), 2)
        self.assertIn(f'portfolios [] -> [{self.portfolio.id}]', rows[0].detail)
        self.assertIn(f'portfolios [{self.portfolio.id}] -> []', rows[1].detail)
        self.assertIn(f'projects [] -> [{self.project.id}]', rows[1].detail)

    def test_a_refused_edit_writes_no_row(self):
        engine_id = self.make_engine()
        for overrides in ({'w_severity': '99'}, {'t_urgent': 'abc'}, {'name': ''}):
            self.edit(engine_id, **overrides)
        self.assertEqual(self.audit_rows('update_prioritization_engine'), [])

    def test_the_edit_and_its_audit_row_stand_or_fall_together(self):
        from models.native import NativePrioritizationEngine

        def broken_stage(*args, **kwargs):
            raise RuntimeError('audit insert failed')

        engine_id = self.make_engine()
        with patch('routes.config.log_action', broken_stage):
            res = self.edit(engine_id, name='Never saved', w_severity='32', w_net='0')
        self.assertEqual(res.status_code, 200)
        self.db.session.rollback()
        self.db.session.expire_all()
        engine = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual((engine.name, engine.weights['severity']), ('Audit engine', 30))


class PrioritizationEngineSetDefaultAuditTest(_AuditTest):

    LIST_URL = '/config/prioritization-engines'
    ACTION = 'set_default_prioritization_engine'

    def setUp(self):
        super().setUp()
        # The migrations seed a default engine; the cases below start from "no default" and name their own.
        from models.native import NativePrioritizationEngine
        self.db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
        self.db.session.commit()

    def make_engine(self, name, is_default=False):
        from models.native import NativePrioritizationEngine
        engine = NativePrioritizationEngine(name=name, is_default=is_default, weights={}, risk_thresholds={})
        self.db.session.add(engine)
        self.db.session.commit()
        return engine.id

    def defaults(self):
        from models.native import NativePrioritizationEngine
        self.db.session.rollback()
        self.db.session.expire_all()
        return sorted(e.id for e in self.db.session.query(NativePrioritizationEngine).filter_by(is_default=True))

    def set_default(self, engine_id):
        with patch('utils.priority_recompute.trigger_priority_recompute_all_products') as recompute:
            res = self.client.post(self.LIST_URL, data={'action': 'set_default', 'engine_id': str(engine_id)})
        return res, recompute

    def test_a_switch_writes_one_row_naming_actor_old_and_new_default(self):
        old_id = self.make_engine('Old default', is_default=True)
        new_id = self.make_engine('New default')
        res, recompute = self.set_default(new_id)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.defaults(), [new_id])
        recompute.assert_called_once()
        rows = self.audit_rows(self.ACTION)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.user_id, row.user_name, row.user_email, row.user_role, row.actor_type),
                         (self.admin.id, 'Audit Admin', self.admin.email, 'admin', 'human'))
        self.assertEqual((row.target_type, row.target_id), ('prioritization_engine', str(new_id)))
        self.assertEqual(row.detail, f'Default engine Old default (id {old_id}) -> New default (id {new_id})')

    def test_a_switch_with_no_previous_default_says_none(self):
        new_id = self.make_engine('First default')
        self.set_default(new_id)
        rows = self.audit_rows(self.ACTION)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].detail, f'Default engine none -> First default (id {new_id})')

    def test_a_failed_audit_insert_rolls_the_switch_back(self):
        old_id = self.make_engine('Old default', is_default=True)
        new_id = self.make_engine('New default')

        def broken_stage(*args, **kwargs):
            raise RuntimeError('audit insert failed')

        with patch('routes.config.log_action', broken_stage):
            res, recompute = self.set_default(new_id)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.defaults(), [old_id])
        recompute.assert_not_called()
        self.assertEqual(self.audit_rows(self.ACTION), [])

    def test_an_unknown_or_malformed_id_writes_nothing_and_keeps_the_default(self):
        old_id = self.make_engine('Old default', is_default=True)
        for bad in ('999999', 'abc', '', '-1', '1' * 40):
            res, recompute = self.set_default(bad)
            self.assertEqual(res.status_code, 200)
            recompute.assert_not_called()
            self.assertEqual(self.defaults(), [old_id])
        self.assertEqual(self.audit_rows(self.ACTION), [])
        res = self.client.post(self.LIST_URL, data={'action': 'set_default'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.defaults(), [old_id])
        self.assertEqual(self.audit_rows(self.ACTION), [])


if __name__ == '__main__':
    unittest.main()
