"""Two small audit fixes (next-train-0820).

SEC-0819-F1 -- setting or clearing a Project's clone token on the Project settings form writes one audit row in the
form's own transaction, with the actor and without the token; a failed commit stores nothing and writes no row, and the
failure logs the exception's class only.

TEAM-MEMBER-AUTHORITY-F1 -- a role change's audit detail names a person without a name by e-mail, not "None".
"""
import logging
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_product_access_grants import _Base as _GrantsBase
from tests.test_team_visibility_last_owner import _Base as _ProjectBase


class ProjectCloneTokenAuditTest(_ProjectBase):
    TOKEN = 'glpat-sec0819-f1-token'
    KEY = 'CLONE_TOKEN_PROJECT_9701'
    URL = '/project/9701/settings'

    def setUp(self):
        super().setUp()
        self.login(self.admin)

    def post(self, **extra):
        data = {'dedup_scope': 'environment'}
        data.update(extra)
        return self.client.post(self.URL, data=data)

    def token_rows(self):
        from models.dashboard import AuditLog
        self.fresh()
        return self.db.session.query(AuditLog).filter(AuditLog.action.like('project_clone_token_%')).order_by(
            AuditLog.id).all()

    def setting(self):
        from models import SystemSetting
        self.fresh()
        return self.db.session.get(SystemSetting, self.KEY)

    def test_setting_the_token_writes_one_row_with_the_actor_and_without_the_token(self):
        resp = self.post(clone_token=self.TOKEN)
        self.assertEqual(resp.status_code, 302)
        stored = self.setting()
        self.assertIsNotNone(stored)
        self.assertTrue(stored.is_secret)
        rows = self.token_rows()
        self.assertEqual([r.action for r in rows], ['project_clone_token_set'])
        row = rows[0]
        self.assertEqual((row.user_id, row.actor_type, row.target_type, row.target_id),
                         (self.admin.id, 'human', 'product', '9701'))
        self.assertIn('lo-project', row.detail)
        self.assertNotIn(self.TOKEN, row.detail)

    def test_clearing_the_token_writes_exactly_one_row(self):
        self.post(clone_token=self.TOKEN)
        self.post(clear_clone_token='1')
        self.assertIsNone(self.setting())
        rows = self.token_rows()
        self.assertEqual([r.action for r in rows], ['project_clone_token_set', 'project_clone_token_cleared'])
        self.assertEqual((rows[1].user_id, rows[1].actor_type), (self.admin.id, 'human'))
        self.assertNotIn(self.TOKEN, rows[1].detail)

    def test_a_save_that_leaves_the_token_alone_writes_no_token_row(self):
        self.post(clone_token='********')
        self.post()
        self.post(clear_clone_token='1')        # nothing stored, nothing cleared
        self.assertEqual(self.token_rows(), [])

    def test_a_failed_commit_stores_no_token_writes_no_row_and_logs_no_token(self):
        with patch.object(self.db.session, 'commit', side_effect=RuntimeError(f'boom {self.TOKEN}')):
            with self.assertLogs(level='DEBUG') as logs:
                logging.getLogger('audit_fixes_0820').debug('start')    # assertLogs needs one record
                self.post(clone_token=self.TOKEN)
        self.assertIsNone(self.setting())
        self.assertEqual(self.token_rows(), [])
        self.assertFalse([line for line in logs.output if self.TOKEN in line], 'the token reached a log record')
        failure = [line for line in logs.output if 'PROJECT_SETTINGS_UPDATE' in line]
        self.assertEqual(len(failure), 1)
        self.assertIn('RuntimeError', failure[0])
        self.assertNotIn('Traceback', failure[0])
        self.assertTrue(any('correlation ID' in m for m in self.flashes()))


class RoleChangeAuditDetailTest(_GrantsBase):

    def test_a_nameless_person_is_named_by_e_mail_in_the_audit_detail(self):
        nameless = self._user('pag-nameless', 'user')
        nameless.name = None
        self.db.session.add(nameless)
        self.db.session.commit()
        res = self.client.post(f'/config/users/{nameless.id}/role', data={'role': 'po'})
        self.assertEqual(res.status_code, 302)
        (row,) = self.audit_rows('role_change')
        self.assertNotIn('None', row.detail)
        self.assertIn('pag-nameless@example.test', row.detail)
        self.assertIn("from 'user' to 'po'", row.detail)


if __name__ == '__main__':
    unittest.main()
