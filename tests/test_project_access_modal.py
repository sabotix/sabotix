"""Access management opens as a modal on the project page.

The panel used to be a page you navigated away to. It is now fetched into a
modal on /project/<id> (the same lazy-load shape the changelog modal uses), so
granting someone access no longer costs you your place on the project.

Two things have to stay true for that to work:
- the fragment is a fragment -- no base.html chrome injected into an open modal;
- every form in it comes back to the project page it was submitted from, and
  only to a same-origin path.

The standalone page keeps working; it is still linked from the config screens.
"""
import os
import sys
import unittest
from datetime import date

import html5lib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ProjectAccessModalTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        from models.native import NativeProject, NativeAppUser
        self.db = _db

        self.admin = User(id="access-admin", name="Admin", email="admin@access.test")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.add(NativeAppUser(email=self.admin.email, first_name="Admin",
                                          last_name="", username=self.admin.id))

        self.outsider = User(id="access-outsider", name="Outsider", email="out@access.test")
        self.outsider.role = "user"
        self.db.session.add(self.outsider)

        self.project = NativeProject(name="access-project")
        self.db.session.add(self.project)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user=None):
        user = user or self.admin
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _url(self, **qs):
        base = f"/config/products/{self.project.id}/access"
        if qs:
            base += "?" + "&".join(f"{k}={v}" for k, v in qs.items())
        return base

    # -- the fragment ------------------------------------------------------

    def test_partial_returns_a_fragment_not_a_page(self):
        self._login()
        body = self.client.get(self._url(partial=1)).get_data(as_text=True)
        self.assertNotIn("<html", body.lower())
        self.assertNotIn("<body", body.lower())
        self.assertIn("Direct Project Members", body)
        self.assertIn("Assigned Operational Teams", body)

    def test_partial_expands_its_forms_in_place(self):
        """Bootstrap cannot stack a modal on a modal, so inside the panel the
        grant/assign forms are collapses, not nested modals."""
        self._login()
        body = self.client.get(self._url(partial=1)).get_data(as_text=True)
        self.assertIn('id="grantUserInline"', body)
        self.assertIn('id="assignTeamInline"', body)
        self.assertNotIn('data-bs-target="#addUserModal"', body)

    def test_partial_save_grant_button_belongs_to_the_grant_form(self):
        """Malformed nesting made browsers move Save Grant outside its form,
        so clicking it after selecting a user submitted nothing."""
        self._login()
        body = self.client.get(self._url(partial=1)).get_data(as_text=True)
        fragment = html5lib.parseFragment(
            body, treebuilder='etree', namespaceHTMLElements=False,
        )
        grant_form = next(
            form for form in fragment.findall('.//form')
            if form.attrib.get('id') == 'grantUserForm'
        )
        submit_labels = [
            ''.join(button.itertext()).strip()
            for button in grant_form.findall('.//button')
            if button.attrib.get('type') == 'submit'
        ]
        self.assertIn('Save Grant', submit_labels)

    def test_standalone_page_still_works_and_keeps_its_modals(self):
        self._login()
        res = self.client.get(self._url())
        body = res.get_data(as_text=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn("<html", body.lower())
        self.assertIn('id="addUserModal"', body)
        self.assertIn("Direct Project Members", body)

    def test_denied_partial_answers_with_a_fragment_not_a_redirect(self):
        """A 302 fetched into a modal would render the dashboard inside it."""
        self._login(self.outsider)
        res = self.client.get(self._url(partial=1))
        self.assertEqual(res.status_code, 403)
        self.assertIn("do not have permission", res.get_data(as_text=True))

    # -- coming back to the project ---------------------------------------

    def test_grant_returns_to_the_page_it_was_submitted_from(self):
        self._login()
        res = self.client.post(
            f"/config/products/{self.project.id}/access/users",
            data={"user_id": self.outsider.id, "access_level": "developer",
                  "return_url": f"/project/{self.project.id}"})
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers['Location'].endswith(f"/project/{self.project.id}"))

    def test_grant_without_a_return_url_still_lands_on_the_access_page(self):
        self._login()
        res = self.client.post(
            f"/config/products/{self.project.id}/access/users",
            data={"user_id": self.outsider.id, "access_level": "developer"})
        self.assertEqual(res.status_code, 302)
        self.assertIn("/access", res.headers['Location'])

    def test_return_url_cannot_leave_the_site(self):
        self._login()
        for hostile in ("//evil.example.com", "https://evil.example.com"):
            res = self.client.post(
                f"/config/products/{self.project.id}/access/users",
                data={"user_id": self.outsider.id, "access_level": "viewer",
                      "return_url": hostile})
            self.assertNotIn("evil.example.com", res.headers['Location'], hostile)

    def test_project_page_opens_the_panel_instead_of_navigating_away(self):
        self._login()
        body = self.client.get(f"/project/{self.project.id}").get_data(as_text=True)

        self.assertIn('data-bs-target="#projectAccessModal"', body)
        self.assertIn('data-lazy-src', body)
        # The Access button is no longer a link off the page.
        self.assertNotIn(
            f'href="/config/products/{self.project.id}/access" class="btn btn-outline-secondary btn-sm',
            body)

    def test_revoke_also_comes_back(self):
        from models.native import NativeProjectMember
        self._login()
        self.db.session.add(NativeProjectMember(
            product_id=self.project.id, user_id=self.outsider.id, access_level="viewer"))
        self.db.session.commit()

        res = self.client.post(
            f"/config/products/{self.project.id}/access/users/{self.outsider.id}/delete",
            data={"return_url": f"/project/{self.project.id}"})
        self.assertTrue(res.headers['Location'].endswith(f"/project/{self.project.id}"))
        self.assertIsNone(self.db.session.query(NativeProjectMember)
                          .filter_by(product_id=self.project.id, user_id=self.outsider.id).first())


if __name__ == "__main__":
    unittest.main()
