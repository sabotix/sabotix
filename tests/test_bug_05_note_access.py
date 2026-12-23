"""BUG-05: the note routes and the note form follow the finding page's access rule.

`POST /finding/<id>/note` had only @login_required, while the finding page requires
`require_product_access('viewer', resource='finding')`, and `can_finding_add_note` allowed any signed-in user. On dev
every signed-in user resolves to 'viewer' on every project (services/access_service.get_project_access_level, the
read-only baseline), so this is hardening: the route, edit/delete and the form now ask the same rule, and stay right
when the access model tightens (multitenancy scopes it by organization, MT-08 B). The one real defect on dev: an admin's
note to a finding that does not exist went to the database, which refused it; it is a 404 now.

A user without access cannot be built on dev, so that case is simulated where the decorator decides it: the
finding -> project resolution returns nothing, the decorator's deny path.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class NoteAccessTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        from models.native import (NativeAppUser, NativeEnvironment, NativeFinding, NativeProduct,
                                   NativeProject, NativeTest)
        self.db = db
        db.create_all()
        product = NativeProduct(name='BUG05 portfolio')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name='bug05-service', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='prod', product_id=project.id, status='active')
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title='scan')
        db.session.add(test)
        db.session.flush()
        self.finding = NativeFinding(test_id=test.id, title='BUG05 finding', severity='High', active=True)
        db.session.add(self.finding)
        for uid, role in (('admin_bug05', 'admin'), ('author_bug05', 'user'), ('other_bug05', 'user')):
            user = User(id=uid, name=uid, email=f'{uid}@test.com')
            user.role = role
            db.session.add(user)
            db.session.add(NativeAppUser(username=uid, email=f'{uid}@test.com'))
        db.session.commit()
        self.finding_id = self.finding.id
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------------

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def _notes(self):
        from models.native import NativeNote
        self.db.session.expire_all()
        return self.db.session.query(NativeNote).all()

    def _note_audits(self):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter(AuditLog.action.in_(['note_add', 'note_edit', 'note_delete'])).all()

    def _add(self, finding_id=None, text='A note'):
        return self.client.post(f'/finding/{finding_id or self.finding_id}/note', data={'note': text})

    def _note_by(self, uid, text='Mine'):
        self._login(uid)
        self._add(text=text)
        (note,) = [n for n in self._notes() if n.entry == text]
        return note.id

    # -- add -------------------------------------------------------------------------

    def test_a_viewer_adds_a_note(self):
        self._login('other_bug05')
        self._add(text='viewer note')
        self.assertEqual([n.entry for n in self._notes()], ['viewer note'])
        self.assertEqual(len(self._note_audits()), 1)

    def test_a_user_the_finding_page_refuses_cannot_add_a_note(self):
        self._login('other_bug05')
        with patch('utils.auth.resolve_finding_project_id', return_value=None):
            response = self._add(text='should not land')
        self.assertEqual(response.status_code, 302)
        self.assertNotIn(f'/finding/{self.finding_id}', response.headers['Location'])
        self.assertEqual(self._notes(), [])
        self.assertEqual(self._note_audits(), [])

    def test_a_note_to_a_missing_finding_is_not_written(self):
        missing = self.finding_id + 1000
        self._login('admin_bug05')
        self.assertEqual(self._add(finding_id=missing).status_code, 404)
        self._login('other_bug05')
        response = self._add(finding_id=missing)
        self.assertEqual(response.status_code, 302)   # the finding page's own answer: no hint that the id is free
        self.assertEqual(self._notes(), [])
        self.assertEqual(self._note_audits(), [])

    # -- edit and delete ---------------------------------------------------------------

    def test_the_author_edits_and_deletes_and_nobody_else_but_an_admin(self):
        note_id = self._note_by('author_bug05')
        self._login('other_bug05')
        self.client.post(f'/finding/{self.finding_id}/note/{note_id}/edit', data={'note': 'hijacked'})
        self.client.post(f'/finding/{self.finding_id}/note/{note_id}/delete')
        self.assertEqual([n.entry for n in self._notes()], ['Mine'])
        self._login('author_bug05')
        self.client.post(f'/finding/{self.finding_id}/note/{note_id}/edit', data={'note': 'Mine, edited'})
        self.assertEqual([n.entry for n in self._notes()], ['Mine, edited'])
        self._login('admin_bug05')
        self.client.post(f'/finding/{self.finding_id}/note/{note_id}/delete')
        self.assertEqual(self._notes(), [])

    def test_an_author_who_cannot_see_the_finding_cannot_edit_or_delete(self):
        note_id = self._note_by('author_bug05')
        self._login('author_bug05')
        with patch('utils.auth.resolve_finding_project_id', return_value=None):
            self.client.post(f'/finding/{self.finding_id}/note/{note_id}/edit', data={'note': 'after losing access'})
            self.client.post(f'/finding/{self.finding_id}/note/{note_id}/delete')
        self.assertEqual([n.entry for n in self._notes()], ['Mine'])

    # -- the form agrees with the route ---------------------------------------------------

    def test_the_note_form_follows_the_same_rule(self):
        from models import User
        from services.action_capability_service import ActionCapabilityService as caps
        viewer = self.db.session.get(User, 'other_bug05')
        admin = self.db.session.get(User, 'admin_bug05')
        pid = self.finding.test.environment.product_id
        self.assertTrue(caps.can_finding_add_note(self.db.session, viewer, self.finding, project_id=pid).allowed)
        refused = caps.can_finding_add_note(self.db.session, viewer, self.finding, project_id=pid,
                                            access_map={pid: None})
        self.assertFalse(refused.allowed)
        self.assertTrue(caps.can_finding_add_note(self.db.session, admin, self.finding, project_id=pid,
                                                  access_map={pid: None}).allowed)


if __name__ == '__main__':
    unittest.main()
