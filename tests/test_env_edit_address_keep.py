"""ENV-EDIT-ADDRESS-KEEP: an address the edit form cannot store (an SSH remote, another scheme, no host) never wipes
the stored one. The warning is still shown; a blank field still clears; the create action is unchanged."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg02c_support import GITLAB_URL, PROJECT  # noqa: E402
from tests.test_sec_14_repo_address_authority import UNCONNECTED, _PageCase, _environment  # noqa: E402

SSH_REMOTE = 'git@scm.unconnected.example:team/app.git'
UNSTORABLE = (SSH_REMOTE, 'ssh://git@scm.unconnected.example/team/app.git', 'ftp://scm.unconnected.example/team/app',
              'https:///no-host')


def _warned(flashes):
    return any(category == 'warning' and 'Repository URL was not saved' in text for category, text in flashes)


class EditKeepsTheStoredAddressTest(_PageCase):

    def test_an_admin_pasting_an_ssh_remote_keeps_a_connection_address(self):
        stored = f'{GITLAB_URL}/{PROJECT}'
        for value in UNSTORABLE:
            with self.subTest(value=value):
                response, flashes = self.post_env(self.people['admin'], source_code_management_uri=value)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.address(), stored)
                self.assertTrue(_warned(flashes), flashes)
                self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)

    def test_a_maintainer_on_a_host_without_a_connection_keeps_the_address(self):
        stored = f'{UNCONNECTED}/team/app'
        self.set_address(stored)
        for value in UNSTORABLE:
            with self.subTest(value=value):
                response, flashes = self.post_env(self.people['maintainer'], source_code_management_uri=value,
                                                  description='notes')
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.address(), stored)
                self.assertTrue(_warned(flashes), flashes)
                self.assertEqual(_environment(self.db, self.environment_id).description, 'notes')   # the rest saved
        self.assertEqual(self.audit_actions(), [])

    def test_a_maintainer_pasting_an_ssh_remote_on_a_connection_address_is_not_refused(self):
        # Nothing changes, so no authority is needed; the stored connection address stays.
        stored = f'{GITLAB_URL}/{PROJECT}'
        response, flashes = self.post_env(self.people['maintainer'], source_code_management_uri=SSH_REMOTE)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.address(), stored)
        self.assertTrue(_warned(flashes), flashes)
        self.assertEqual(self.audit_actions(), [])

    def test_a_blank_field_still_clears_where_clearing_is_allowed(self):
        self.post_env(self.people['admin'], source_code_management_uri='')
        self.assertIsNone(self.address())
        self.set_address(f'{UNCONNECTED}/team/app')
        _response, flashes = self.post_env(self.people['maintainer'], source_code_management_uri='   ')
        self.assertIsNone(self.address())
        self.assertFalse(_warned(flashes), flashes)

    def test_a_maintainer_still_cannot_clear_a_connection_address(self):
        self.post_env(self.people['maintainer'], source_code_management_uri='')
        self.assertEqual(self.address(), f'{GITLAB_URL}/{PROJECT}')
        self.assertEqual(self.audit_actions(), ['environment_scm_change_refused'])

    def test_a_storable_address_is_still_saved(self):
        target = f'{UNCONNECTED}/team/other'
        self.set_address(None)
        self.post_env(self.people['maintainer'], source_code_management_uri=target)
        self.assertEqual(self.address(), target)


class CreateIsUnchangedTest(_PageCase):

    def _create(self, user, name, value):
        from models.native import NativeEnvironment
        client = self.client_for(user)
        client.post(f'/config/products/{self.project_id}/environments',
                    data={'action': 'create', 'name': name, 'source_code_management_uri': value})
        flashes = self.flashes(client)
        self.db.session.expire_all()
        env = self.db.session.query(NativeEnvironment).filter_by(product_id=self.project_id, name=name).one()
        return env, flashes

    def test_creating_with_an_ssh_remote_stores_no_address_and_warns(self):
        env, flashes = self._create(self.people['admin'], 'fresh', SSH_REMOTE)
        self.assertIsNone(env.source_code_management_uri)
        self.assertTrue(_warned(flashes), flashes)

    def test_creating_with_an_http_address_stores_it(self):
        env, _flashes = self._create(self.people['maintainer'], 'fresh', f'{UNCONNECTED}/team/app')
        self.assertEqual(env.source_code_management_uri, f'{UNCONNECTED}/team/app')


if __name__ == '__main__':
    unittest.main()
