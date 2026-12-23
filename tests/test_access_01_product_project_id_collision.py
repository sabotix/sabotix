"""
tests/test_access_01_product_project_id_collision.py

Access 01 — a path parameter that could name a row in either of two tables is
not evidence of which one it names.

`NativeProject` (table `n_product`, the "Product") and `NativeEngagement`
(table `n_project`, the "Project"/"Engagement") have independent
auto-increment sequences, so the same number routinely names a row in both —
77 such pairs on the dev database when this was written. `config_environments`
was bound to BOTH `/config/products/<id>/environments` and
`/config/projects/<id>/environments`, could not tell which prefix it had been
entered through, and matched on either:

    (NativeEnvironment.product_id == proj_id) | (NativeEnvironment.project_id == proj_id)

Two consequences, one cosmetic and one not:

* another product's environment appeared in the list, editable and deletable,
  whenever the numbers collided;
* the access check ran `get_project_access_level(user, <raw path value>)`,
  which that function documents as taking a PRODUCT id — so on the engagement
  path it decided the user's rights against an unrelated product that merely
  shared the number.

Every fixture here constructs the collision deliberately rather than hoping
for one: the tests would otherwise pass on any database whose sequences happen
not to have met yet, which is exactly how this survived in production.

Isolated SQLite, no outbound I/O.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class IdCollisionTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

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
        self.db = _db
        from models.native import (NativeProduct, NativeProject, NativeEngagement,
                                   NativeEnvironment, NativeAppUser, NativeProjectMember)

        self.admin = User(id="a01admin", name="Admin", email="a01admin@test.com")
        self.admin.role = "admin"
        # Maintainer on the COLLIDING product only — no grant anywhere near the
        # product whose environments the engagement path actually manages.
        self.outsider = User(id="a01outsider", name="Outsider", email="a01outsider@test.com")
        self.outsider.role = "user"
        # Maintainer on the real owning product.
        self.insider = User(id="a01insider", name="Insider", email="a01insider@test.com")
        self.insider.role = "user"
        self.db.session.add_all([self.admin, self.outsider, self.insider])
        self.db.session.flush()
        for u in (self.admin, self.outsider, self.insider):
            self.db.session.add(NativeAppUser(email=u.email, first_name=u.name,
                                              last_name="", username=u.id))
        self.db.session.flush()

        portfolio = NativeProduct(name="Portfolio A01")
        self.db.session.add(portfolio); self.db.session.flush()

        # --- the collision, built on purpose -----------------------------
        # `real` owns the engagement. `collider` is an unrelated product whose
        # n_product.id is forced to equal that engagement's n_project.id.
        self.real = NativeProject(name="real-product", prod_type_id=portfolio.id)
        self.db.session.add(self.real); self.db.session.flush()

        # Push the engagement sequence ahead of the product sequence, so the
        # number we are about to reuse is free on the product side — the same
        # way the two sequences drift apart in production.
        for filler in range(3):
            self.db.session.add(NativeEngagement(product_id=self.real.id, name=f"filler {filler}"))
        self.db.session.flush()

        self.engagement = NativeEngagement(product_id=self.real.id, name="Development")
        self.db.session.add(self.engagement); self.db.session.flush()

        self.collider = NativeProject(name="collider-product", prod_type_id=portfolio.id)
        self.collider.id = self.engagement.id
        self.db.session.add(self.collider)
        self.db.session.flush()
        self.assertEqual(self.collider.id, self.engagement.id,
                         "fixture must actually collide, or it proves nothing")

        # real product's environment, reachable through the engagement.
        self.real_env = NativeEnvironment(product_id=self.real.id, project_id=self.engagement.id,
                                          name="REALENVMARKER", type="ci_cd", status="active")
        # collider product's own environment, no engagement of its own.
        self.collider_env = NativeEnvironment(product_id=self.collider.id, project_id=None,
                                              name="COLLIDERENVMARKER", type="ci_cd", status="active")
        self.db.session.add_all([self.real_env, self.collider_env])
        self.db.session.flush()

        # Grants: outsider -> collider, insider -> real.
        self.db.session.add_all([
            NativeProjectMember(product_id=self.collider.id, user_id=self.outsider.id,
                                access_level="maintainer"),
            NativeProjectMember(product_id=self.real.id, user_id=self.insider.id,
                                access_level="maintainer"),
        ])
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    # -- listing -----------------------------------------------------------

    def test_manual_findings_gate_precedes_reads_and_mutations(self):
        from models import User
        from models.native import NativeTest, NativeFinding
        url = f'/config/environments/{self.real_env.id}/findings'
        unassigned = User(id='a01-unassigned', name='Unassigned', email='unassigned@test.com')
        unassigned.role = 'user'
        self.db.session.add(unassigned)
        self.db.session.commit()
        def login(user):
            self._login(user)
        for user in (self.outsider, unassigned):
            login(user)
            self.assertEqual(self.client.get(url).status_code, 403)
            for action in ('create', 'edit', 'delete'):
                self.assertEqual(self.client.post(url, data={
                    'action': action, 'title': 'forbidden', 'id': 1,
                }).status_code, 403)
        self.assertEqual(self.db.session.query(NativeTest).filter_by(
            environment_id=self.real_env.id, title='Manual Assessment').count(), 0)
        login(self.insider)
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(self.client.post(url, data={
            'action': 'create', 'title': 'permitted', 'severity': 'High',
        }).status_code, 302)
        finding = self.db.session.query(NativeFinding).filter_by(title='permitted').one()
        login(self.outsider)
        for action in ('edit', 'delete'):
            self.assertEqual(self.client.post(url, data={
                'action': action, 'id': finding.id, 'title': 'forbidden',
            }).status_code, 403)
        self.db.session.refresh(finding)
        self.assertEqual(finding.title, 'permitted')

    def test_product_page_does_not_leak_a_colliding_engagements_environment(self):
        """`/config/products/<collider.id>/environments` must show only the collider's own."""
        self._login(self.admin)
        body = self.client.get(f'/config/products/{self.collider.id}/environments').data.decode()
        self.assertIn('COLLIDERENVMARKER', body)
        self.assertNotIn('REALENVMARKER', body,
                         "the real product's environment must not appear under the collider")

    def test_engagement_page_does_not_leak_a_colliding_products_environment(self):
        """The mirror case: the engagement path must not surface the collider's row.

        `hierarchy-04` turned this path into a redirect onto the owning
        Project's page; the invariant is unchanged and is asserted on what the
        user actually ends up looking at.
        """
        self._login(self.admin)
        body = self.client.get(f'/config/projects/{self.engagement.id}/environments',
                               follow_redirects=True).data.decode()
        self.assertIn('REALENVMARKER', body)
        self.assertNotIn('COLLIDERENVMARKER', body,
                         "an environment of the numerically colliding PRODUCT must not appear")

    def test_engagement_page_titles_the_real_owning_product(self):
        """The header used to name whichever product shared the number."""
        self._login(self.admin)
        resp = self.client.get(f'/config/projects/{self.engagement.id}/environments')
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(
            resp.headers['Location'].endswith(f'/config/products/{self.real.id}/environments'),
            f"must resolve the real owning product, got {resp.headers['Location']}")

        body = self.client.get(resp.headers['Location']).data.decode()
        self.assertIn('real-product', body)
        self.assertNotIn('collider-product', body)

    # -- authorization: the reason this is P0 ------------------------------

    def test_rights_on_the_colliding_product_do_not_grant_the_engagement_page(self):
        """The regression that matters.

        `outsider` is a maintainer of `collider-product` and has no grant on
        `real-product` at all. The engagement path manages `real-product`'s
        environments, so it must refuse — it used to allow, because the access
        check read the path value as a product id.
        """
        self._login(self.outsider)
        resp = self.client.get(f'/config/projects/{self.engagement.id}/environments')
        self.assertEqual(resp.status_code, 302, "must not render for a user without rights")
        # It redirects either way now, so the refusal has to be told apart from
        # the compatibility hop by where it points.
        self.assertNotIn('/environments', resp.headers['Location'],
                         "a refused request must not be handed the environments page")

        resp = self.client.post(f'/config/projects/{self.engagement.id}/environments', data={
            'action': 'delete', 'id': self.real_env.id,
        }, follow_redirects=True)
        from models.native import NativeEnvironment
        self.assertIsNotNone(self.db.session.get(NativeEnvironment, self.real_env.id),
                             "an unauthorized POST must not delete the environment")

    def test_the_real_products_maintainer_is_not_refused_on_the_engagement_path(self):
        """The inverse error: rights on the real product used to be ignored."""
        self._login(self.insider)
        resp = self.client.get(f'/config/projects/{self.engagement.id}/environments')
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(
            resp.headers['Location'].endswith(f'/config/products/{self.real.id}/environments'))
        followed = self.client.get(resp.headers['Location'])
        self.assertEqual(followed.status_code, 200)
        self.assertIn('real-product', followed.data.decode())

    # -- mutation scope ----------------------------------------------------

    def test_delete_refuses_an_environment_outside_the_pages_scope(self):
        """Numeric collision is not membership."""
        from models.native import NativeEnvironment

        self._login(self.admin)
        # From the collider's PRODUCT page, try to delete the real product's env.
        self.client.post(f'/config/products/{self.collider.id}/environments', data={
            'action': 'delete', 'id': self.real_env.id,
        }, follow_redirects=True)
        self.assertIsNotNone(self.db.session.get(NativeEnvironment, self.real_env.id))

        # From the ENGAGEMENT path, try to delete the collider product's env.
        # Since hierarchy-04 that path no longer accepts POST at all, so the
        # refusal is now the framework's — assert the outcome, not the route.
        resp = self.client.post(f'/config/projects/{self.engagement.id}/environments', data={
            'action': 'delete', 'id': self.collider_env.id,
        })
        self.assertEqual(resp.status_code, 405)
        self.assertIsNotNone(self.db.session.get(NativeEnvironment, self.collider_env.id))

    def test_edit_refuses_an_environment_outside_the_pages_scope(self):
        from models.native import NativeEnvironment

        self._login(self.admin)
        self.client.post(f'/config/products/{self.collider.id}/environments', data={
            'action': 'edit', 'id': self.real_env.id, 'name': 'HIJACKED', 'type': 'ci_cd',
            'status': 'active',
        }, follow_redirects=True)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeEnvironment, self.real_env.id).name,
                         'REALENVMARKER')

    # -- the ordinary case must still work ---------------------------------

    def test_in_scope_delete_and_edit_still_work(self):
        from models.native import NativeEnvironment

        self._login(self.admin)
        # An engagement-linked environment is edited from its owning Project's
        # page — the only page there is since hierarchy-04.
        self.client.post(f'/config/products/{self.real.id}/environments', data={
            'action': 'edit', 'id': self.real_env.id, 'name': 'Development 2', 'type': 'ci_cd',
            'status': 'active',
        }, follow_redirects=True)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeEnvironment, self.real_env.id).name,
                         'Development 2')

        self.client.post(f'/config/products/{self.collider.id}/environments', data={
            'action': 'delete', 'id': self.collider_env.id,
        }, follow_redirects=True)
        self.assertIsNone(self.db.session.get(NativeEnvironment, self.collider_env.id))

    def test_create_records_the_real_product_not_the_path_parameter(self):
        """The created row's `product_id` must be the Project being managed.

        It used to take the engagement id — a product reference pointing at
        whatever product happened to share the number. Since hierarchy-04 the
        create form lives only on the Project's own page, and there is no
        second ID space left for it to confuse this with.
        """
        from models.native import NativeEnvironment

        self._login(self.admin)
        self.client.post(f'/config/products/{self.real.id}/environments', data={
            'action': 'create', 'name': 'Staging', 'type': 'ci_cd', 'status': 'active',
        }, follow_redirects=True)

        created = (self.db.session.query(NativeEnvironment)
                   .filter(NativeEnvironment.name == 'Staging').one())
        self.assertEqual(created.product_id, self.real.id)
        self.assertNotEqual(created.product_id, self.collider.id)

    def test_product_page_lists_environments_created_outside_the_projects_flow(self):
        """Regression for the shape that has no engagement at all.

        `collider_env` has `project_id IS NULL`; filtering the product page on
        `product_id` alone must still find it, or dropping the OR would hide
        every environment created straight from this page.
        """
        self._login(self.admin)
        body = self.client.get(f'/config/products/{self.collider.id}/environments').data.decode()
        self.assertIn('COLLIDERENVMARKER', body)


if __name__ == "__main__":
    unittest.main()
