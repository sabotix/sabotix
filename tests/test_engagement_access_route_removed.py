"""There is no engagement-level access management, and there never was.

/config/projects/<id>/access and its four POST siblings looked like a working
feature -- the engagement list page even had a button for it -- but every one
of them raised InvalidRequestError the moment it was called: they queried
NativeProjectMember.filter_by(project_id=...), and that model's column is
product_id. They also fetched a NativeProject by an *engagement* id.

Grants exist at portfolio and project level only; an engagement can only
inherit. So the routes are gone and the page points one level up, at the
project access page that actually works.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class EngagementAccessRouteRemovedTestCase(unittest.TestCase):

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
        from models.native import NativeProject, NativeEngagement, NativeAppUser
        self.db = _db

        self.admin = User(id="eng-admin", name="Admin", email="admin@eng.test")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.add(NativeAppUser(email=self.admin.email, first_name="Admin",
                                          last_name="", username=self.admin.id))

        self.project = NativeProject(name="eng-project")
        self.db.session.add(self.project); self.db.session.flush()
        self.engagement = NativeEngagement(name="an engagement", product_id=self.project.id)
        self.db.session.add(self.engagement)
        self.db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_the_dead_endpoints_are_gone(self):
        eid = self.engagement.id
        self.assertEqual(self.client.get(f"/config/projects/{eid}/access").status_code, 404)
        for path, method in (
            (f"/config/projects/{eid}/access/users", "post"),
            (f"/config/projects/{eid}/access/teams", "post"),
            (f"/config/projects/{eid}/access/users/someone/delete", "post"),
            (f"/config/projects/{eid}/access/teams/1/delete", "post"),
        ):
            res = getattr(self.client, method)(path)
            self.assertEqual(res.status_code, 404, path)

    def test_the_engagement_list_no_longer_exists_to_point_anywhere(self):
        """`hierarchy-04` removed the Engagement list this used to inspect.

        The point it proved — that nothing offers engagement-level access
        management — now holds more strongly: the screen is gone, and the path
        lands on the Project whose access page is the real one.
        """
        res = self.client.get(f"/config/products/{self.project.id}/projects")
        self.assertEqual(res.status_code, 302)
        self.assertTrue(
            res.headers["Location"].endswith(f"/config/products/{self.project.id}/environments"))

        body = self.client.get(res.headers["Location"]).get_data(as_text=True)
        self.assertNotIn(f"/config/projects/{self.engagement.id}/access", body)

    def test_the_project_access_page_it_points_at_still_works(self):
        res = self.client.get(f"/config/products/{self.project.id}/access")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Direct Project Members", res.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
