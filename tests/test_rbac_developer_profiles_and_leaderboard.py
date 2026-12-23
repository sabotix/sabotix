"""
Unit & integration tests for RBAC Developer Profiles and Leaderboard:
- routes/developer.py::developer_list (/developers)
- routes/developer.py::developer_profile (/developer/<user_id>): since 0.9.3 a redirect to the Scorecard of the Profile;
  the numbers are checked through the Profile (services/profile_scorecard_service.py)
- routes/performance.py::calculate_performance (/performance)
- services/access_service.py::get_primary_owner_for_product, get_primary_contacts_for_product
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone, timedelta
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class RbacDeveloperProfilesAndLeaderboardTestCase(unittest.TestCase):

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

        from models import db as _db
        self.db = _db

        # Create Admin User
        self.admin = self._create_user("admin-uuid", "admin@example.com", "Admin User", role="admin")

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id

    def _create_user(self, user_id, email, name="User", role="user"):
        from models.dashboard import User
        u = User(id=user_id, name=name, email=email)
        u.role = role
        self.db.session.add(u)
        self.db.session.flush()
        return u

    def _create_product_type(self, name="DefaultType"):
        from models.native import NativeProduct
        pt = NativeProduct(name=name)
        self.db.session.add(pt)
        self.db.session.flush()
        return pt

    def _create_product(self, name, prod_type_id=None):
        from models.native import NativeProject
        if not prod_type_id:
            pt = self._create_product_type(f"Type-{name}")
            prod_type_id = pt.id
        prod = NativeProject(name=name, prod_type_id=prod_type_id)
        self.db.session.add(prod)
        self.db.session.flush()
        return prod

    def _add_product_member(self, product_id, user_id, access_level):
        from models.native import NativeProjectMember
        m = NativeProjectMember(product_id=product_id, user_id=user_id, access_level=access_level)
        self.db.session.add(m)
        self.db.session.flush()
        return m

    def test_developer_list_aggregates_rbac_grantees(self):
        """User with developer+ access across multiple products appears once with aggregated stats."""
        self._login(self.admin)

        prod1 = self._create_product("Prod-1")
        prod2 = self._create_product("Prod-2")

        dev_user = self._create_user("dev-uuid-1", "dev1@example.com", "Dev One")
        viewer_user = self._create_user("view-uuid-2", "view2@example.com", "Viewer Only")
        deactivated_user = self._create_user("deact-uuid-3", "deact3@example.com", "Deactivated Dev", role="deactivated")

        self._add_product_member(prod1.id, dev_user.id, "developer")
        self._add_product_member(prod2.id, dev_user.id, "maintainer")
        self._add_product_member(prod1.id, viewer_user.id, "viewer")
        self._add_product_member(prod1.id, deactivated_user.id, "developer")
        self.db.session.commit()

        # Mock cached products
        products_mock = [
            {'info': {'id': prod1.id, 'name': 'Prod-1'}, 'stats': {'total': 10, 'active': 5, 'critical': 1, 'high': 2, 'mitigated': 5, 'breaches': 0, 'score': 20.0}},
            {'info': {'id': prod2.id, 'name': 'Prod-2'}, 'stats': {'total': 20, 'active': 8, 'critical': 2, 'high': 3, 'mitigated': 12, 'breaches': 1, 'score': 40.0}},
        ]

        with patch('routes.developer.get_cached_products', return_value={'products': products_mock}):
            res = self.client.get('/developers')
            self.assertEqual(res.status_code, 200)
            html = res.data.decode('utf-8')
            self.assertIn("Dev One", html)
            self.assertIn("/developer/dev-uuid-1", html)
            self.assertNotIn("Viewer Only", html)
            self.assertNotIn("Deactivated Dev", html)

    def test_developer_profile_opens_the_scorecard_of_the_profile_by_uuid(self):
        """The old address redirects to the person's own Profile, whose Scorecard tab draws the numbers."""
        dev_user = self._create_user("dev-uuid-alpha", "alpha@example.com", "Alpha Dev")
        self._login(dev_user)

        prod = self._create_product("Prod-Alpha")
        self._add_product_member(prod.id, dev_user.id, "developer")
        self.db.session.commit()

        res = self.client.get(f'/developer/{dev_user.id}')
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers['Location'], '/profile/#scorecard')
        res = self.client.get(f'/developer/{dev_user.id}', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')
        self.assertIn("Alpha Dev", html)
        self.assertIn("Prod-Alpha", html)
        self.assertIn('data-profile-panel="scorecard"', html)

    def test_admin_is_sent_to_the_profile_of_the_person_with_the_scorecard_under_it(self):
        dev_user = self._create_user("dev-uuid-beta", "beta@example.com", "Beta Dev")
        prod = self._create_product("Prod-Beta")
        self._add_product_member(prod.id, dev_user.id, "developer")
        self.db.session.commit()
        self._login(self.admin)

        res = self.client.get(f'/developer/{dev_user.id}')
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers['Location'], '/profile/dev-uuid-beta#scorecard')
        html = self.client.get(f'/developer/{dev_user.id}', follow_redirects=True).data.decode('utf-8')
        self.assertIn("Beta Dev", html)
        self.assertIn("Prod-Beta", html)
        self.assertIn('data-profile-scorecard', html)

    def test_developer_profile_unknown_uuid_404(self):
        """Unknown UUID returns 404."""
        self._login(self.admin)
        res = self.client.get('/developer/non-existent-uuid-999')
        self.assertEqual(res.status_code, 404)

    def test_an_integer_id_is_no_longer_a_legacy_scorecard(self):
        """The pre-RBAC fallback (an integer NativeAppUser id opened for an administrator) is gone: 404."""
        from models.native import NativeAppUser
        legacy = NativeAppUser(username='legacy-person', email='legacy@example.com')
        self.db.session.add(legacy)
        self.db.session.commit()
        self._login(self.admin)
        self.assertEqual(self.client.get(f'/developer/{legacy.id}').status_code, 404)

    def test_regular_user_cannot_view_another_developer_profile(self):
        viewer = self._create_user("viewer-uuid", "viewer@example.com", "Viewer")
        target = self._create_user("target-uuid", "target@example.com", "Target")
        self.db.session.commit()
        self._login(viewer)

        res = self.client.get(f'/developer/{target.id}')

        self.assertEqual(res.status_code, 404)
        self.assertNotIn(b'target@example.com', res.data)
        # And the Profile address of the other person, which the redirect would have sent an administrator to.
        self.assertEqual(self.client.get(f'/profile/{target.id}').status_code, 404)

    def test_who_may_open_a_scorecard_is_the_rule_the_old_page_had(self):
        """admin and sec_admin: anyone's; every other role (manager and po included): their own, 404 for others."""
        target = self._create_user("target-uuid", "target@example.com", "Target")
        self.db.session.commit()
        for role in ('admin', 'sec_admin', 'manager', 'po', 'user'):
            person = self._create_user(f"{role}-person-uuid", f"{role}-person@example.com", f"Person {role}", role=role)
            self.db.session.commit()
            self._login(person)
            with self.subTest(role=role, which='own'):
                res = self.client.get(f'/developer/{person.id}')
                self.assertEqual((res.status_code, res.headers['Location']), (302, '/profile/#scorecard'))
            with self.subTest(role=role, which='other'):
                res = self.client.get(f'/developer/{target.id}')
                if role in ('admin', 'sec_admin'):
                    self.assertEqual((res.status_code, res.headers['Location']),
                                     (302, '/profile/target-uuid#scorecard'))
                else:
                    self.assertEqual(res.status_code, 404)

    def test_scorecard_numbers_follow_access_level_and_scope(self):
        """The grade, totals and Projects table come from the person's developer-or-higher Projects only."""
        from services import profile_scorecard_service
        dev_user = self._create_user("dev-uuid-gamma", "gamma@example.com", "Gamma Dev")
        counted = self._create_product("Prod-Counted")
        viewer_only = self._create_product("Prod-Viewer-Only")
        self._add_product_member(counted.id, dev_user.id, "developer")
        self._add_product_member(viewer_only.id, dev_user.id, "viewer")
        self.db.session.commit()

        card = profile_scorecard_service.scorecard(dev_user, self.app.config.get('FINDINGS_SERVICE')
                                                   or self.app.config['DOJO_SERVICE'])
        self.assertEqual([p['info']['name'] for p in card['products']], ['Prod-Counted'])
        self.assertEqual(card['stats']['projects'], 1)
        self.assertEqual(card['stats']['compliance'], 100.0)       # a Project and nothing open
        self.assertEqual(card['stats']['mitigation_rate'], 100.0)  # nothing found yet
        self.assertTrue(card['stats']['grade'])
        self.assertEqual(card['historical']['labels'], [])

        nobody = self._create_user("dev-uuid-none", "none@example.com", "No Projects")
        self.db.session.commit()
        empty = profile_scorecard_service.scorecard(nobody, self.app.config.get('FINDINGS_SERVICE')
                                                    or self.app.config['DOJO_SERVICE'])
        self.assertEqual(empty['products'], [])
        self.assertEqual((empty['stats']['projects'], empty['stats']['compliance']), (0, 0.0))
        self.assertEqual(empty['stats']['mitigation_rate'], 100.0)

    def test_calculate_performance_buckets_owners_and_developers(self):
        """calculate_performance correctly categorizes Owner vs Developer and retains user_id."""
        prod1 = self._create_product("Perf-Prod-1")
        owner = self._create_user("owner-uuid", "owner@example.com", "Alice Owner")
        dev = self._create_user("dev-uuid", "dev@example.com", "Bob Developer")

        self._add_product_member(prod1.id, owner.id, "owner")
        self._add_product_member(prod1.id, dev.id, "developer")
        self.db.session.commit()

        products_mock = [{
            'info': {'id': prod1.id, 'name': 'Perf-Prod-1', 'contacts': {'manager': 'Unassigned', 'manager_id': None, 'technical': 'Unassigned', 'technical_id': None}},
            'stats': {'total': 10, 'active': 4, 'mitigated': 6, 'critical': 0, 'high': 1, 'breaches': 0, 'rate': 60.0, 'score': 10.0, 'oldest_finding_date': None}
        }]

        from routes.performance import calculate_performance
        leaderboard = calculate_performance(products_mock)

        self.assertEqual(len(leaderboard), 2)
        owner_entry = next(e for e in leaderboard if e['name'] == 'Alice Owner')
        dev_entry = next(e for e in leaderboard if e['name'] == 'Bob Developer')

        self.assertEqual(owner_entry['user_id'], 'owner-uuid')
        self.assertIn('Perf-Prod-1', owner_entry['managed'])
        self.assertEqual(owner_entry['developed'], [])

        self.assertEqual(dev_entry['user_id'], 'dev-uuid')
        self.assertIn('Perf-Prod-1', dev_entry['developed'])
        self.assertEqual(dev_entry['managed'], [])
        self.assertEqual(dev_entry['avg_efficiency'], 60.0)

    def test_calculate_performance_excludes_viewer_only_access(self):
        """A plain 'viewer' grant is read-only visibility, not a scoring-worthy
        contribution -- it must not appear on the leaderboard as a Developer."""
        prod1 = self._create_product("Perf-Prod-Viewer")
        viewer = self._create_user("viewer-uuid", "viewer@example.com", "Just A Viewer")

        self._add_product_member(prod1.id, viewer.id, "viewer")
        self.db.session.commit()

        products_mock = [{
            'info': {'id': prod1.id, 'name': 'Perf-Prod-Viewer', 'contacts': {'manager': 'Unassigned', 'manager_id': None, 'technical': 'Unassigned', 'technical_id': None}},
            'stats': {'total': 10, 'active': 4, 'mitigated': 6, 'critical': 0, 'high': 1, 'breaches': 0, 'rate': 60.0, 'score': 10.0, 'oldest_finding_date': None}
        }]

        from routes.performance import calculate_performance
        leaderboard = calculate_performance(products_mock)

        self.assertEqual(leaderboard, [])

    def test_calculate_performance_excludes_deactivated_rbac_user(self):
        prod = self._create_product("Perf-Prod-Deactivated")
        active = self._create_user("active-dev", "active@example.com", "Active Dev")
        deactivated = self._create_user(
            "deactivated-dev", "gone@example.com", "Deactivated Dev", role="deactivated"
        )
        self._add_product_member(prod.id, active.id, "developer")
        self._add_product_member(prod.id, deactivated.id, "developer")
        self.db.session.commit()

        products = [{
            'info': {'id': prod.id, 'name': prod.name, 'contacts': {
                'manager': 'Unassigned', 'manager_id': None,
                'technical': 'Unassigned', 'technical_id': None,
            }},
            'stats': {'total': 2, 'active': 1, 'mitigated': 1, 'critical': 0,
                      'high': 1, 'breaches': 0, 'rate': 50.0, 'score': 10.0,
                      'oldest_finding_date': None},
        }]

        from routes.performance import calculate_performance
        leaderboard = calculate_performance(products)

        self.assertEqual([entry['name'] for entry in leaderboard], ['Active Dev'])

    def test_calculate_performance_excludes_deactivated_fallback_contact(self):
        prod = self._create_product("Perf-Fallback-Deactivated")
        deactivated = self._create_user(
            "deactivated-contact", "contact@example.com", "Deactivated Contact",
            role="deactivated",
        )
        self.db.session.commit()
        products = [{
            'info': {'id': prod.id, 'name': prod.name, 'contacts': {
                'manager': 'Deactivated Contact', 'manager_id': deactivated.id,
                'technical': 'Unassigned', 'technical_id': None,
            }},
            'stats': {'total': 0, 'active': 0, 'mitigated': 0, 'critical': 0,
                      'high': 0, 'breaches': 0, 'rate': 0.0, 'score': 0.0,
                      'oldest_finding_date': None},
        }]

        from routes.performance import calculate_performance
        self.assertEqual(calculate_performance(products), [])

    def test_performance_page_renders_owner_and_developer_labels(self):
        """Leaderboard template renders Owner and Developer headers."""
        self._login(self.admin)
        prod = self._create_product("Perf-Page-Prod")
        dev = self._create_user("dev-perf", "devperf@example.com", "Dev Perf")
        self._add_product_member(prod.id, dev.id, "developer")
        self.db.session.commit()

        res = self.client.get('/performance')
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')
        self.assertIn("Dev Perf", html)
        self.assertIn("Owner", html)
        self.assertNotIn("Mgr", html)

    def test_access_service_primary_contacts_helpers(self):
        """get_primary_owner_for_product and get_primary_contacts_for_product return correct RBAC users."""
        from services.access_service import get_primary_owner_for_product, get_primary_contacts_for_product

        prod = self._create_product("Prod-Helpers")
        u_owner = self._create_user("u-owner", "owner@example.com", "Super Owner")
        u_dev = self._create_user("u-dev", "dev@example.com", "Super Dev")

        self._add_product_member(prod.id, u_owner.id, "owner")
        self._add_product_member(prod.id, u_dev.id, "developer")
        self.db.session.commit()

        owner_id, owner_name = get_primary_owner_for_product(prod.id)
        self.assertEqual(owner_id, "u-owner")
        self.assertEqual(owner_name, "Super Owner")

        contacts = get_primary_contacts_for_product(prod.id)
        self.assertEqual(contacts['owner_id'], "u-owner")
        self.assertEqual(contacts['owner_name'], "Super Owner")
        self.assertEqual(contacts['technical_id'], "u-dev")
        self.assertEqual(contacts['technical_name'], "Super Dev")

    def test_access_service_primary_contacts_bulk(self):
        """get_primary_contacts_bulk resolves contacts for multiple products in bulk."""
        from services.access_service import get_primary_contacts_bulk

        prod1 = self._create_product("Prod-Bulk-1")
        prod2 = self._create_product("Prod-Bulk-2")
        u_owner = self._create_user("u-bulk-owner", "bulkowner@example.com", "Bulk Owner")
        u_dev = self._create_user("u-bulk-dev", "bulkdev@example.com", "Bulk Dev")

        self._add_product_member(prod1.id, u_owner.id, "owner")
        self._add_product_member(prod2.id, u_dev.id, "developer")
        self.db.session.commit()

        bulk_contacts = get_primary_contacts_bulk([prod1.id, prod2.id])
        self.assertIn(prod1.id, bulk_contacts)
        self.assertIn(prod2.id, bulk_contacts)

        self.assertEqual(bulk_contacts[prod1.id]['owner_id'], "u-bulk-owner")
        self.assertEqual(bulk_contacts[prod1.id]['owner_name'], "Bulk Owner")
        self.assertEqual(bulk_contacts[prod1.id]['technical_id'], None)

        self.assertEqual(bulk_contacts[prod2.id]['owner_id'], None)
        self.assertEqual(bulk_contacts[prod2.id]['technical_id'], "u-bulk-dev")
        self.assertEqual(bulk_contacts[prod2.id]['technical_name'], "Bulk Dev")


if __name__ == "__main__":
    unittest.main()
