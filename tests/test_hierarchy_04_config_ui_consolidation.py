"""
tests/test_hierarchy_04_config_ui_consolidation.py

Hierarchy 04 — a Project must not appear to contain Projects.

The hierarchy is Product -> Project -> Environment -> Scan -> Finding. Under a
Project, the Config UI offered a second list called "Projects": the legacy
Engagement layer (`NativeEngagement`, table `n_project`), with its own
create/edit/delete. The import path stopped producing those rows at migration
061 — `n_environment.project_id` was made nullable in the same migration, "so
new environments don't need an engagement row going forward" — but this screen
kept creating one for every environment it made, and `internal plan
hierarchy-03b-merge-cutover.md` recorded the consolidation as finished when it
had not happened.

Three things are asserted here, and the second is the one with teeth:

* the layer is no longer offered — the screen is gone, its POST is refused,
  and the environments a Project owns are listed directly under it;
* **nothing is lost.** Existing Engagement rows, existing `project_id` links,
  environment settings, name history, and multiple environments sharing one
  engagement all survive and stay editable. This is a UI consolidation, not a
  data migration, and a test that only checked for HTTP 200 would not notice
  the difference;
* the `n_product` / `n_project` ID spaces still never get confused for each
  other — the invariant `access-01` established, re-checked on the paths this
  change reshapes.

Isolated SQLite, no outbound I/O. The real-schema insert (`project_id` NULL on
a migrated PostgreSQL database) is in test_hierarchy_04_postgresql.py, since
SQLite would accept it whether or not the column is actually nullable there.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class ConfigUIConsolidationTestCase(unittest.TestCase):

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
                                   NativeEnvironment, NativeEnvironmentNameHistory,
                                   NativeAppUser, NativeProjectMember)

        self.admin = User(id="h04admin", name="Admin", email="h04admin@test.com")
        self.admin.role = "admin"
        self.maintainer = User(id="h04maint", name="Maint", email="h04maint@test.com")
        self.maintainer.role = "user"
        self.outsider = User(id="h04out", name="Out", email="h04out@test.com")
        self.outsider.role = "user"
        self.db.session.add_all([self.admin, self.maintainer, self.outsider])
        self.db.session.flush()
        for u in (self.admin, self.maintainer, self.outsider):
            self.db.session.add(NativeAppUser(email=u.email, first_name=u.name,
                                              last_name="", username=u.id))
        self.db.session.flush()

        # Product (portfolio) -> two Projects.
        self.portfolio = NativeProduct(name="Portfolio H04")
        self.other_portfolio = NativeProduct(name="Portfolio H04 Other")
        self.db.session.add_all([self.portfolio, self.other_portfolio])
        self.db.session.flush()

        self.project = NativeProject(name="h04-project", prod_type_id=self.portfolio.id)
        self.sibling = NativeProject(name="h04-sibling", prod_type_id=self.portfolio.id)
        self.elsewhere = NativeProject(name="h04-elsewhere", prod_type_id=self.other_portfolio.id)
        self.db.session.add_all([self.project, self.sibling, self.elsewhere])
        self.db.session.flush()

        # Push the engagement sequence past the project sequence, the way the
        # two independent sequences drift apart in production — the collision
        # tests below need the number they reuse to be free on the other side.
        for filler in range(3):
            self.db.session.add(NativeEngagement(product_id=self.project.id,
                                                 name=f"filler {filler}"))
        self.db.session.flush()

        # A legacy Engagement carrying TWO environments — the shape the removed
        # screen could not show and the new one must not collapse.
        self.engagement = NativeEngagement(product_id=self.project.id, name="Legacy Engagement",
                                           description="engagement description",
                                           source_code_management_uri="https://scm.example/eng")
        self.db.session.add(self.engagement); self.db.session.flush()

        self.legacy_env = NativeEnvironment(
            product_id=self.project.id, project_id=self.engagement.id,
            name="LEGACYENVMARKER", type="ci_cd", status="active",
            description="legacy description",
            source_code_management_uri="https://scm.example/legacy",
            ai_review_enabled=False)
        self.legacy_sibling_env = NativeEnvironment(
            product_id=self.project.id, project_id=self.engagement.id,
            name="SECONDONSAMEENGAGEMENT", type="pentest", status="completed",
            start_date=date(2026, 1, 1), end_date=date(2026, 1, 31))
        # The post-061 shape: no engagement at all.
        self.modern_env = NativeEnvironment(
            product_id=self.project.id, project_id=None,
            name="MODERNENVMARKER", type="ci_cd", status="active")
        # A neighbour that must never appear on this project's page.
        self.foreign_env = NativeEnvironment(
            product_id=self.sibling.id, project_id=None,
            name="FOREIGNENVMARKER", type="ci_cd", status="active")
        self.db.session.add_all([self.legacy_env, self.legacy_sibling_env,
                                 self.modern_env, self.foreign_env])
        self.db.session.flush()

        self.db.session.add(NativeEnvironmentNameHistory(
            environment_id=self.legacy_env.id, old_name="ITSOLDNAME"))

        self.db.session.add_all([
            NativeProjectMember(product_id=self.project.id, user_id=self.maintainer.id,
                                access_level="maintainer"),
            NativeProjectMember(product_id=self.sibling.id, user_id=self.outsider.id,
                                access_level="maintainer"),
        ])
        self.db.session.commit()

        self.env_url = f"/config/products/{self.project.id}/environments"

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    # -- the layer is no longer created ------------------------------------

    def test_creating_an_environment_makes_no_engagement_row(self):
        """The screen used to write a shadow `n_project` row per environment."""
        from models.native import NativeEngagement, NativeEnvironment

        before = self.db.session.query(NativeEngagement).count()
        self._login(self.maintainer)
        self.client.post(self.env_url, data={
            'action': 'create', 'name': 'FRESHENV', 'type': 'ci_cd', 'status': 'active',
            'description': 'fresh', 'source_code_management_uri': 'https://scm.example/fresh',
            'ai_review_enabled': '1',
        }, follow_redirects=True)

        self.assertEqual(self.db.session.query(NativeEngagement).count(), before,
                         "no engagement row may be created for a new environment")

        created = self.db.session.query(NativeEnvironment).filter_by(name='FRESHENV').one()
        self.assertEqual(created.product_id, self.project.id)
        self.assertIsNone(created.project_id)
        # The settings the form carries must survive the create, not just the row.
        self.assertEqual(created.description, 'fresh')
        self.assertEqual(created.source_code_management_uri, 'https://scm.example/fresh')
        self.assertTrue(created.ai_review_enabled)

    def test_a_new_environment_is_listed_and_editable_on_the_page_that_made_it(self):
        """`project_id` NULL must not put a row outside its own page's scope."""
        from models.native import NativeEnvironment

        self._login(self.maintainer)
        self.client.post(self.env_url, data={
            'action': 'create', 'name': 'ROUNDTRIP', 'type': 'ci_cd', 'status': 'active',
        }, follow_redirects=True)
        created = self.db.session.query(NativeEnvironment).filter_by(name='ROUNDTRIP').one()

        self.assertIn('ROUNDTRIP', self.client.get(self.env_url).get_data(as_text=True))

        self.client.post(self.env_url, data={
            'action': 'edit', 'id': created.id, 'name': 'ROUNDTRIP2',
            'type': 'ci_cd', 'status': 'archived',
        }, follow_redirects=True)
        self.db.session.expire_all()
        refreshed = self.db.session.get(NativeEnvironment, created.id)
        self.assertEqual(refreshed.name, 'ROUNDTRIP2')
        self.assertEqual(refreshed.status, 'archived')

    def test_the_create_form_cannot_write_into_another_project(self):
        from models.native import NativeEnvironment

        self._login(self.outsider)  # maintainer on `sibling`, nothing on `project`
        self.client.post(self.env_url, data={
            'action': 'create', 'name': 'CROSSPROJECT', 'type': 'ci_cd', 'status': 'active',
        }, follow_redirects=True)
        self.assertIsNone(
            self.db.session.query(NativeEnvironment).filter_by(name='CROSSPROJECT').first())

    # -- nothing is lost ----------------------------------------------------

    def test_every_environment_of_the_project_is_listed_under_it(self):
        """Both engagement-linked rows and the post-061 one, and nothing else."""
        self._login(self.maintainer)
        body = self.client.get(self.env_url).get_data(as_text=True)

        self.assertIn('LEGACYENVMARKER', body)
        self.assertIn('SECONDONSAMEENGAGEMENT', body,
                      "a second environment on the same engagement must not be hidden")
        self.assertIn('MODERNENVMARKER', body)
        self.assertNotIn('FOREIGNENVMARKER', body)

    def test_the_engagement_rows_and_their_links_survive(self):
        """A UI consolidation must not touch data."""
        from models.native import NativeEngagement, NativeEnvironment

        self._login(self.maintainer)
        self.client.get(self.env_url)
        self.client.post(self.env_url, data={
            'action': 'create', 'name': 'ANOTHER', 'type': 'ci_cd', 'status': 'active',
        }, follow_redirects=True)

        self.db.session.expire_all()
        eng = self.db.session.get(NativeEngagement, self.engagement.id)
        self.assertIsNotNone(eng)
        self.assertEqual(eng.name, "Legacy Engagement")
        self.assertEqual(eng.source_code_management_uri, "https://scm.example/eng")
        self.assertEqual(
            self.db.session.get(NativeEnvironment, self.legacy_env.id).project_id,
            self.engagement.id,
            "an existing environment must keep its legacy engagement link")
        self.assertEqual(
            self.db.session.get(NativeEnvironment, self.legacy_sibling_env.id).project_id,
            self.engagement.id)

    def test_editing_a_legacy_environment_keeps_its_link_and_records_history(self):
        from models.native import NativeEnvironment, NativeEnvironmentNameHistory

        self._login(self.maintainer)
        self.client.post(self.env_url, data={
            'action': 'edit', 'id': self.legacy_env.id, 'name': 'RENAMEDLEGACY',
            'type': 'ci_cd', 'status': 'active', 'description': 'edited description',
            'source_code_management_uri': 'https://scm.example/edited',
            'ai_review_enabled': '0',
        }, follow_redirects=True)

        self.db.session.expire_all()
        env = self.db.session.get(NativeEnvironment, self.legacy_env.id)
        self.assertEqual(env.name, 'RENAMEDLEGACY')
        self.assertEqual(env.description, 'edited description')
        self.assertEqual(env.source_code_management_uri, 'https://scm.example/edited')
        self.assertFalse(env.ai_review_enabled)
        self.assertEqual(env.project_id, self.engagement.id,
                         "editing through the consolidated page must not sever the link")

        names = {h.old_name for h in self.db.session.query(NativeEnvironmentNameHistory)
                 .filter_by(environment_id=self.legacy_env.id).all()}
        self.assertEqual(names, {'ITSOLDNAME', 'LEGACYENVMARKER'},
                         "the pre-existing history entry must survive and the rename be added")

    def test_pentest_dates_of_an_existing_environment_are_shown_not_dropped(self):
        self._login(self.maintainer)
        body = self.client.get(self.env_url).get_data(as_text=True)
        self.assertIn('2026-01-01', body)
        self.assertIn('2026-01-31', body)

    def test_pentest_edit_with_an_unreadable_date_is_refused_and_saves_nothing(self):
        from models.native import NativeEnvironment, NativeEnvironmentNameHistory

        self._login(self.maintainer)
        env_id = self.legacy_sibling_env.id
        for field, value in (('start_date', 'not-a-date'), ('end_date', '2026-02-30'), ('start_date', '2026-2-3')):
            with self.subTest(field=field, value=value):
                data = {'action': 'edit', 'id': env_id, 'name': 'RENAMEDPENTEST', 'type': 'pentest',
                        'status': 'completed', 'description': 'changed',
                        'start_date': '2026-03-01', 'end_date': '2026-03-31'}
                data[field] = value
                resp = self.client.post(self.env_url, data=data, follow_redirects=True)
                self.assertEqual(resp.status_code, 200)
                self.assertIn('Start date and end date must be YYYY-MM-DD.', resp.get_data(as_text=True))
                self.db.session.expire_all()
                env = self.db.session.get(NativeEnvironment, env_id)
                self.assertEqual(env.name, 'SECONDONSAMEENGAGEMENT')
                self.assertEqual((env.start_date, env.end_date), (date(2026, 1, 1), date(2026, 1, 31)))
                self.assertEqual(self.db.session.query(NativeEnvironmentNameHistory).filter_by(
                    environment_id=env_id).count(), 0)

    def test_pentest_edit_and_create_with_readable_dates_save_them(self):
        from models.native import NativeEnvironment

        self._login(self.maintainer)
        self.client.post(self.env_url, data={
            'action': 'edit', 'id': self.legacy_sibling_env.id, 'name': 'SECONDONSAMEENGAGEMENT',
            'type': 'pentest', 'status': 'completed', 'start_date': '2026-03-01', 'end_date': ''},
            follow_redirects=True)
        self.client.post(self.env_url, data={
            'action': 'create', 'name': 'NEWPENTEST', 'type': 'pentest', 'status': 'active',
            'start_date': '2026-04-01', 'end_date': '2026-04-30'}, follow_redirects=True)
        self.db.session.expire_all()
        edited = self.db.session.get(NativeEnvironment, self.legacy_sibling_env.id)
        self.assertEqual((edited.start_date, edited.end_date), (date(2026, 3, 1), None))
        created = self.db.session.query(NativeEnvironment).filter_by(name='NEWPENTEST').one()
        self.assertEqual((created.start_date, created.end_date), (date(2026, 4, 1), date(2026, 4, 30)))

    def test_pentest_create_with_an_unreadable_date_is_refused_and_creates_nothing(self):
        from models.native import NativeEnvironment

        self._login(self.maintainer)
        resp = self.client.post(self.env_url, data={
            'action': 'create', 'name': 'BADDATEPENTEST', 'type': 'pentest', 'status': 'active',
            'start_date': 'tomorrow', 'end_date': ''}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn('Start date and end date must be YYYY-MM-DD.', resp.get_data(as_text=True))
        self.assertIsNone(self.db.session.query(NativeEnvironment).filter_by(name='BADDATEPENTEST').first())

    # -- Environment -> Scan -> Finding, on both shapes ---------------------

    def test_findings_page_works_for_legacy_and_post_061_environments(self):
        self._login(self.maintainer)
        for env in (self.legacy_env, self.modern_env):
            with self.subTest(env=env.name):
                resp = self.client.get(f'/config/environments/{env.id}/findings')
                self.assertEqual(resp.status_code, 200)
                body = resp.get_data(as_text=True)
                # The back link must reach the Project's page, not dead-end on
                # an engagement id that half these rows do not have.
                self.assertIn(f'/config/products/{self.project.id}/environments', body)

    def test_a_finding_created_under_a_post_061_environment_is_reachable(self):
        from models.native import NativeFinding, NativeTest

        self._login(self.maintainer)
        self.client.post(f'/config/environments/{self.modern_env.id}/findings', data={
            'action': 'create', 'title': 'H04MANUALFINDING', 'severity': 'High',
            'description': 'manual', 'mitigation': '',
        }, follow_redirects=True)

        finding = self.db.session.query(NativeFinding).filter_by(
            title='H04MANUALFINDING').one()
        test = self.db.session.get(NativeTest, finding.test_id)
        self.assertEqual(test.environment_id, self.modern_env.id)
        self.assertIn('H04MANUALFINDING',
                      self.client.get(f'/config/environments/{self.modern_env.id}/findings')
                      .get_data(as_text=True))

    # -- terminology and navigation ----------------------------------------

    def test_the_project_list_links_to_environments_not_to_a_second_project_list(self):
        self._login(self.admin)
        body = self.client.get('/config/products').get_data(as_text=True)

        self.assertIn(f'/config/products/{self.project.id}/environments', body)
        self.assertNotIn(f'/config/products/{self.project.id}/projects', body)
        self.assertNotIn('Manage Projects', body)

        # And the link it offers actually resolves.
        self.assertEqual(self.client.get(self.env_url).status_code, 200)

    def test_the_environments_page_does_not_name_an_engagement(self):
        self._login(self.maintainer)
        body = self.client.get(self.env_url).get_data(as_text=True)
        self.assertIn('Environments for h04-project', body)
        self.assertNotIn('Legacy Engagement', body,
                         "the engagement is not a layer the page presents")

    def test_the_product_portfolio_still_lists_its_projects(self):
        """Product -> Project is a real relationship and stays visible."""
        self._login(self.admin)
        body = self.client.get(
            f'/config/products?type_id={self.portfolio.id}').get_data(as_text=True)
        self.assertIn('h04-project', body)
        self.assertIn('h04-sibling', body)
        self.assertNotIn('h04-elsewhere', body)

    def test_config_navigation_names_the_project_management_surface(self):
        self._login(self.admin)
        body = self.client.get('/config/products').get_data(as_text=True)
        self.assertIn('Project management', body)
        self.assertNotIn('Product scopes', body)
        # NAV-01 part 2 (owner decision K1-K8): the legacy Project mappings page left the menu; the page stays.
        self.assertNotIn('Project mappings', body)

    # -- the two ID spaces stay apart --------------------------------------

    def test_the_legacy_engagement_path_resolves_the_owner_not_the_number(self):
        """`n_project.id` is never read as an `n_product.id`.

        The engagement's id is forced to equal an unrelated Project's id, the
        way the two sequences collide in production.
        """
        from models.native import NativeProject

        collider = NativeProject(name="h04-collider", prod_type_id=self.portfolio.id)
        collider.id = self.engagement.id
        self.db.session.add(collider)
        self.db.session.commit()
        self.assertEqual(collider.id, self.engagement.id, "fixture must actually collide")

        self._login(self.admin)
        resp = self.client.get(f'/config/projects/{self.engagement.id}/environments')
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(
            resp.headers['Location'].endswith(
                f'/config/products/{self.project.id}/environments'),
            f"must land on the owning project, got {resp.headers['Location']}")

        body = self.client.get(resp.headers['Location']).get_data(as_text=True)
        self.assertIn('h04-project', body)
        self.assertNotIn('h04-collider', body)

    def test_rights_on_a_colliding_project_do_not_open_the_legacy_path(self):
        from models.native import NativeProject, NativeProjectMember

        collider = NativeProject(name="h04-collider", prod_type_id=self.portfolio.id)
        collider.id = self.engagement.id
        self.db.session.add(collider); self.db.session.flush()
        self.db.session.add(NativeProjectMember(
            product_id=collider.id, user_id=self.outsider.id, access_level="maintainer"))
        self.db.session.commit()

        self._login(self.outsider)
        resp = self.client.get(f'/config/projects/{self.engagement.id}/environments')
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn('/environments', resp.headers['Location'],
                         "rights on the numerically colliding project are not rights here")

    def test_the_legacy_path_refuses_post_without_replaying_it(self):
        """An old form submission must not be forwarded into the new scope."""
        from models.native import NativeEnvironment

        self._login(self.admin)
        resp = self.client.post(f'/config/projects/{self.engagement.id}/environments', data={
            'action': 'create', 'name': 'REPLAYED', 'type': 'ci_cd', 'status': 'active',
        })
        self.assertEqual(resp.status_code, 405)
        self.assertIn('GET', resp.headers.get('Allow', ''))
        self.assertIsNone(
            self.db.session.query(NativeEnvironment).filter_by(name='REPLAYED').first())


if __name__ == "__main__":
    unittest.main()
