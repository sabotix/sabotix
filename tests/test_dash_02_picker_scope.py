"""DASH-02: the Projects page's filter bar offers only names the table can show.

The Product, Project and Person pickers used to be built from every project `get_cached_products()` returned,
before the page's per-user access check, so a person could read project, Product and manager names from projects the
table would never list. They are now built from the rows left after that check (and after the Filters exclusion that
`get_cached_products()` already applies), before the page's own filters narrow the table.

Today every signed-in account has at least baseline `viewer` on every project (`access_service`), so the narrowed
access map is set up by patching it: the point is that the pickers follow the map, whatever it says.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from flask import template_rendered

from tests import pg_support


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._cleanup)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        self._sign_in('admin')

    def _cleanup(self):
        self.db.session.remove()
        self.db.drop_all()
        self.ctx.pop()

    def _sign_in(self, role):
        from models.dashboard import User
        user = User(id=f'dash02-{role}', name=role.title(), email=f'dash02-{role}@example.com')
        user.role = role
        self.db.session.add(user)
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
        return user

    def _setting(self, key, value):
        from models import SystemSetting
        self.db.session.merge(SystemSetting(key=key, value=value))
        self.db.session.commit()

    def _portfolio(self, name, *projects):
        """projects: (project name, manager first name or None, technical contact first name or None).
        Returns {project name: id}."""
        from models.native import NativeProduct, NativeProject, NativeAppUser
        portfolio = NativeProduct(name=name)
        self.db.session.add(portfolio)
        self.db.session.flush()
        ids = {}
        for project, manager, technical in projects:
            row = NativeProject(name=project, prod_type_id=portfolio.id)
            for attr, first in (('product_manager', manager), ('technical_contact', technical)):
                if first:
                    person = NativeAppUser(username=first.lower(), first_name=first, last_name='Person',
                                           email=f'{first.lower()}@example.com')
                    self.db.session.add(person)
                    setattr(row, attr, person)
            self.db.session.add(row)
            self.db.session.flush()
            ids[project] = row.id
        self.db.session.commit()
        return ids

    def _get(self, path='/'):
        """GET `path`; (the HTML, the context the page was rendered with)."""
        captured = []

        def record(sender, template, context, **extra):
            captured.append(context)

        template_rendered.connect(record, self.app)
        try:
            response = self.client.get(path)
        finally:
            template_rendered.disconnect(record, self.app)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True), captured[0]


class PickersFollowTheTableTestCase(_Base):

    def setUp(self):
        super().setUp()
        self.visible = self._portfolio('Visible Portfolio', ('proj-visible', 'Alice', 'Bob'))
        self.hidden = self._portfolio('Hidden Portfolio', ('proj-hidden', 'Carol', 'Dave'))

    def _narrowed(self):
        """An account whose access map names only the visible project."""
        return patch('services.access_service.get_all_product_access_levels',
                     return_value={self.visible['proj-visible']: 'viewer'})

    def test_a_project_the_user_cannot_open_gives_no_name_to_any_picker(self):
        self._sign_in('user')
        with self._narrowed():
            html, context = self._get('/')
        self.assertEqual([p['info']['name'] for p in context['products']], ['proj-visible'])
        self.assertEqual(context['all_projects'], ['proj-visible'])
        self.assertEqual(context['all_persons'], ['Alice Person', 'Bob Person'])
        self.assertEqual(context['product_types'], ['Visible Portfolio'])
        for hidden_name in ('proj-hidden', 'Carol Person', 'Dave Person', 'Hidden Portfolio'):
            self.assertNotIn(hidden_name, html)
        for visible_name in ('proj-visible', 'Alice Person', 'Bob Person', 'Visible Portfolio'):
            self.assertIn(visible_name, html)

    def test_an_account_with_baseline_viewer_everywhere_is_offered_every_name(self):
        """No account has less than viewer today, so the unpatched map offers (and lists) both projects."""
        self._sign_in('user')
        html, context = self._get('/')
        self.assertEqual(context['all_projects'], ['proj-hidden', 'proj-visible'])
        self.assertEqual(context['all_persons'], ['Alice Person', 'Bob Person', 'Carol Person', 'Dave Person'])
        self.assertEqual(sorted(p['info']['name'] for p in context['products']), ['proj-hidden', 'proj-visible'])

    def test_an_admin_is_offered_every_name(self):
        html, context = self._get('/')
        self.assertEqual(context['all_projects'], ['proj-hidden', 'proj-visible'])
        self.assertEqual(context['all_persons'], ['Alice Person', 'Bob Person', 'Carol Person', 'Dave Person'])
        self.assertEqual(context['product_types'], ['Hidden Portfolio', 'Visible Portfolio'])
        for name in ('proj-hidden', 'Carol Person', 'Hidden Portfolio'):
            self.assertIn(name, html)

    def test_the_pickers_do_not_shrink_with_the_page_filters(self):
        """They are built before ?q= / ?person= / ?type= narrow the table, so choosing a name keeps the others."""
        _, context = self._get('/?q=proj-visible&person=alice&type=Visible Portfolio')
        self.assertEqual([p['info']['name'] for p in context['products']], ['proj-visible'])
        self.assertEqual(context['all_projects'], ['proj-hidden', 'proj-visible'])
        self.assertEqual(len(context['all_persons']), 4)
        self.assertEqual(context['product_types'], ['Hidden Portfolio', 'Visible Portfolio'])


class PickersFollowTheExclusionTestCase(_Base):

    def setUp(self):
        super().setUp()
        self.live = self._portfolio('Live Portfolio', ('proj-live', 'Alice', None))
        self.parked = self._portfolio('Parked Portfolio', ('proj-parked', 'Erin', None),
                                      ('proj-kept', 'Frank', None))

    def test_an_excluded_products_project_and_manager_are_not_offered(self):
        self._setting('EXCLUDED_TYPES', 'Parked Portfolio')
        html, context = self._get('/')
        self.assertEqual([p['info']['name'] for p in context['products']], ['proj-live'])
        self.assertEqual(context['all_projects'], ['proj-live'])
        self.assertEqual(context['all_persons'], ['Alice Person'])
        self.assertEqual(context['product_types'], ['Live Portfolio'])
        for name in ('proj-parked', 'proj-kept', 'Erin Person', 'Frank Person', 'Parked Portfolio'):
            self.assertNotIn(name, html)

    def test_a_project_kept_by_included_projects_is_offered_with_only_its_own_manager(self):
        self._setting('EXCLUDED_TYPES', 'Parked Portfolio')
        self._setting('INCLUDED_PROJECTS', 'proj-kept')
        html, context = self._get('/')
        self.assertEqual(context['all_projects'], ['proj-kept', 'proj-live'])
        self.assertEqual(context['all_persons'], ['Alice Person', 'Frank Person'])
        self.assertNotIn('proj-parked', html)
        self.assertNotIn('Erin Person', html)

    def test_the_cached_products_lists_are_unchanged_for_their_other_callers(self):
        """get_cached_products() still returns its own pickers lists (built from the same rows it returns)."""
        from routes.dashboard import get_cached_products
        cached = get_cached_products()
        self.assertEqual(cached['all_projects'], sorted(p['info']['name'] for p in cached['products']))
        self.assertEqual(set(cached), {'products', 'all_projects', 'all_persons'})


if __name__ == '__main__':
    unittest.main()
