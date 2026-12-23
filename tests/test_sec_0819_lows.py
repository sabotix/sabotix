"""Opus review of next-train-0819, three low findings.

1. The last-owner guard does not count a read-only role (`manager`) as an owner: such a person cannot act, so an old
   `owner` row of theirs must not let the last acting owner leave.
2. Two owners revoking each other at the same moment leave one owner, not none: the guard locks the parent row before it
   counts (a real two-connection race, as in `tests/test_manual_scan_postgresql.py`).
3. Setting or clearing a Product's clone token writes one audit row in the settings transaction, with the actor and
   without the token; a failed commit writes none.
"""
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_team_visibility_last_owner import _Base


class ManagerIsNotAnOwnerTest(_Base):

    def setUp(self):
        super().setUp()
        from models.native import NativeProductMember, NativeProjectMember, NativeTeamMember
        self.manager = self._user('lo-manager', 'manager')
        self.db.session.add(self.manager)
        self.db.session.flush()
        self.db.session.add_all([
            NativeProjectMember(product_id=9701, user_id=self.alice.id, access_level='owner'),
            NativeProjectMember(product_id=9701, user_id=self.manager.id, access_level='owner'),
            NativeProductMember(product_type_id=9700, user_id=self.alice.id, access_level='owner'),
            NativeProductMember(product_type_id=9700, user_id=self.manager.id, access_level='owner'),
            NativeTeamMember(team_id=9702, user_id=self.manager.id, role='owner'),
        ])
        self.db.session.commit()
        self.login(self.alice)

    def test_the_owner_sets_leave_out_the_manager(self):
        from services.last_owner_guard import product_owner_ids, project_owner_ids, team_owner_ids
        self.assertEqual(project_owner_ids(9701), {self.alice.id})
        self.assertEqual(product_owner_ids(9700), {self.alice.id})
        self.assertEqual(team_owner_ids(9702), {self.alice.id})

    def test_project_last_acting_owner_cannot_revoke_or_demote_themselves(self):
        from models.native import NativeProjectMember
        resp = self.client.post(f'/config/products/9701/access/users/{self.alice.id}/delete')
        self.assertEqual(resp.status_code, 302)
        self.client.post('/config/products/9701/access/users',
                         data={'user_id': [self.alice.id], 'access_level': 'developer'})
        self.fresh()
        row = self.db.session.query(NativeProjectMember).filter_by(product_id=9701, user_id=self.alice.id).one()
        self.assertEqual(row.access_level, 'owner')
        actions = self.audit_actions()
        self.assertNotIn('revoke_project_user', actions)
        self.assertNotIn('grant_project_user', actions)

    def test_product_last_acting_owner_cannot_revoke_or_demote_themselves(self):
        from models.native import NativeProductMember
        self.client.post(f'/config/product-types/9700/access/users/{self.alice.id}/delete')
        self.client.post('/config/product-types/9700/access/users',
                         data={'user_id': [self.alice.id], 'access_level': 'viewer'})
        self.fresh()
        row = self.db.session.query(NativeProductMember).filter_by(product_type_id=9700, user_id=self.alice.id).one()
        self.assertEqual(row.access_level, 'owner')
        self.assertNotIn('revoke_product_type_user', self.audit_actions())

    def test_team_last_acting_owner_cannot_remove_or_demote_themselves(self):
        from models.native import NativeTeamMember
        self.client.post('/teams/9702/members/delete', data={'user_id': self.alice.id})
        self.client.post('/teams/9702/members', data={'user_id': [self.alice.id], 'role': 'member'})
        self.fresh()
        row = self.db.session.query(NativeTeamMember).filter_by(team_id=9702, user_id=self.alice.id).one()
        self.assertEqual(row.role, 'owner')
        self.assertNotIn('remove_team_member', self.audit_actions())

    def test_a_manager_owner_row_can_still_be_removed_by_the_acting_owner(self):
        from models.native import NativeProjectMember
        self.client.post(f'/config/products/9701/access/users/{self.manager.id}/delete')
        self.fresh()
        self.assertIsNone(self.db.session.query(NativeProjectMember).filter_by(
            product_id=9701, user_id=self.manager.id).first())

    def test_admin_may_still_remove_the_last_acting_owner(self):
        from models.native import NativeProjectMember
        self.login(self.admin)
        self.client.post(f'/config/products/9701/access/users/{self.alice.id}/delete')
        self.fresh()
        self.assertIsNone(self.db.session.query(NativeProjectMember).filter_by(
            product_id=9701, user_id=self.alice.id).first())


class MutualRevokeRaceTest(_Base):
    """Alice and Bob own Project 9701 and revoke each other on two connections at once."""

    def setUp(self):
        super().setUp()
        from models.native import NativeProjectMember
        self.db.session.add_all([
            NativeProjectMember(product_id=9701, user_id=self.alice.id, access_level='owner'),
            NativeProjectMember(product_id=9701, user_id=self.bob.id, access_level='owner'),
        ])
        self.db.session.commit()

    def _owners(self):
        from models.native import NativeProjectMember
        self.fresh()
        return {m.user_id for m in self.db.session.query(NativeProjectMember).filter_by(
            product_id=9701, access_level='owner').all()}

    def test_two_concurrent_mutual_revokes_leave_exactly_one_owner(self):
        from services import last_owner_guard
        barrier = threading.Barrier(2)
        real = last_owner_guard._would_leave_none

        def counted_then_wait(*args, **kwargs):
            # Both requests hold their count here before either writes. Without the parent-row lock both arrive
            # and both pass; with it the second request is blocked on the lock, the barrier breaks after the
            # timeout and the first one carries on alone.
            answer = real(*args, **kwargs)
            try:
                barrier.wait(timeout=2)
            except threading.BrokenBarrierError:
                pass
            return answer

        def revoke(actor_id, target_id):
            # Plain ids: an ORM object belongs to the main thread's session.
            client = self.app.test_client()
            with client.session_transaction() as sess:
                sess['_user_id'] = actor_id
                sess['_fresh'] = True
            return client.post(f'/config/products/9701/access/users/{target_id}/delete').status_code

        alice_id, bob_id = self.alice.id, self.bob.id

        with patch.object(last_owner_guard, '_would_leave_none', side_effect=counted_then_wait):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(revoke, alice_id, bob_id), pool.submit(revoke, bob_id, alice_id)]
                codes = [future.result(timeout=60) for future in futures]
        self.assertEqual(codes, [302, 302])
        owners = self._owners()
        self.assertEqual(len(owners), 1, owners)
        revokes = [a for a in self.audit_actions() if a == 'revoke_project_user']
        self.assertEqual(len(revokes), 1)


class ProductCloneTokenAuditTest(_Base):
    TOKEN = 'glpat-sec-0819-value'
    KEY = 'CLONE_TOKEN_PRODUCT_9700'

    def setUp(self):
        super().setUp()
        self.login(self.admin)

    def post(self, **extra):
        data = {'name': 'lo-product'}
        data.update(extra)
        return self.client.post('/product/9700/settings', data=data)

    def token_rows(self):
        from models.dashboard import AuditLog
        self.fresh()
        return self.db.session.query(AuditLog).filter(AuditLog.action.like('product_clone_token_%')).order_by(
            AuditLog.id).all()

    def setting(self):
        from models import SystemSetting
        self.fresh()
        return self.db.session.get(SystemSetting, self.KEY)

    def test_setting_the_token_writes_one_row_with_the_actor_and_without_the_token(self):
        resp = self.post(clone_token=self.TOKEN)
        self.assertEqual(resp.status_code, 302)
        self.assertIsNotNone(self.setting())
        rows = self.token_rows()
        self.assertEqual([r.action for r in rows], ['product_clone_token_set'])
        row = rows[0]
        self.assertEqual((row.user_id, row.actor_type, row.target_type, row.target_id),
                         (self.admin.id, 'human', 'product_type', '9700'))
        self.assertIn('lo-product', row.detail)
        self.assertNotIn(self.TOKEN, row.detail)

    def test_clearing_the_token_writes_one_row(self):
        self.post(clone_token=self.TOKEN)
        self.post(clear_clone_token='1')
        self.assertIsNone(self.setting())
        self.assertEqual([r.action for r in self.token_rows()],
                         ['product_clone_token_set', 'product_clone_token_cleared'])

    def test_a_save_that_leaves_the_token_alone_writes_no_token_row(self):
        self.post(clone_token='********')
        self.post()
        self.post(clear_clone_token='1')        # nothing stored, nothing cleared
        self.assertEqual(self.token_rows(), [])

    def test_a_failed_commit_writes_no_token_row_and_stores_no_token(self):
        with patch.object(self.db.session, 'commit', side_effect=RuntimeError('boom')):
            self.post(clone_token=self.TOKEN)
        self.assertIsNone(self.setting())
        self.assertEqual(self.token_rows(), [])


if __name__ == '__main__':
    unittest.main()
