"""PRODUCT-NAME-CI-01: a Product's name is unique regardless of letter case.

- every UI path that creates or renames a Product refuses a case-only duplicate and names the existing Product as it is
  spelled: New Product, the Create Project form's "New Product...", the Product settings form, onboarding and the
  repository discovery review;
- a Product may still change the case of its own name;
- an import (v2, by `product_type_name`) resolves "Contoso" to an existing "contoso" and creates no second Product; an
  exact spelling wins while two case twins still exist;
- migration 263 builds `uq_n_product_type_name_lower` on a clean table, is a no-op when run again, and with a case-only
  duplicate present logs the names and ids, is not recorded, and lets the run (the boot) go on.
"""
import io
import os
import sys
import unittest

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support  # noqa: E402
from tests import test_sec_14_repo_address_authority as sec14  # noqa: E402

MIGRATION = '263_product_name_lower_unique'
INDEX = 'uq_n_product_type_name_lower'
TAKEN = "A product named &#39;contoso&#39; already exists."      # as the page escapes the flashed sentence


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import NativeAppUser
        self.db = db
        user = User(id='pnci_admin', name='PNCI admin', email='pnci_admin@example.test')
        user.role = 'admin'
        db.session.add(user)
        db.session.add(NativeAppUser(email=user.email, first_name='PNCI', last_name='admin', username='pnci_admin'))
        db.session.commit()
        self.user = user

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.user.id
            sess['_fresh'] = True
        return client

    def product(self, name):
        from models.native import NativeProduct
        product = NativeProduct(name=name)
        self.db.session.add(product)
        self.db.session.commit()
        return product

    def names(self):
        from models.native import NativeProduct
        self.db.session.expire_all()
        return sorted(name for (name,) in self.db.session.query(NativeProduct.name))


class UiPathsTestCase(_Base):

    def test_new_product_refuses_a_case_only_duplicate(self):
        self.product('contoso')
        response = self.client().post('/config/products/new', data={'name': 'CONToso'}, follow_redirects=True)
        self.assertIn(TAKEN, response.get_data(as_text=True))
        self.assertEqual(self.names(), ['contoso'])

    def test_create_project_with_a_new_product_refuses_a_case_only_duplicate_and_creates_neither(self):
        from models.native import NativeProject
        self.product('contoso')
        response = self.client().post('/config/products', data={
            'action': 'create', 'name': 'contoso-engine', 'prod_type_id': 'new', 'new_product_name': ' CONTOSO '},
            follow_redirects=True)
        self.assertIn(TAKEN, response.get_data(as_text=True))
        self.assertEqual(self.names(), ['contoso'])
        self.assertEqual(self.db.session.query(NativeProject).filter_by(name='contoso-engine').count(), 0)

    def test_product_settings_refuse_renaming_to_a_case_only_twin_but_allow_changing_its_own_case(self):
        from models.native import NativeProduct
        first = self.product('contoso')
        second = self.product('driftwood')
        client = self.client()

        response = client.post(f'/product/{second.id}/settings', data={'name': 'Contoso'}, follow_redirects=True)
        self.assertIn(TAKEN, response.get_data(as_text=True))
        self.assertEqual(self.names(), ['contoso', 'driftwood'])

        response = client.post(f'/product/{first.id}/settings', data={'name': 'CONToso'}, follow_redirects=True)
        self.assertNotIn('already exists', response.get_data(as_text=True))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeProduct, first.id).name, 'CONToso')

    def test_onboarding_refuses_a_case_only_duplicate(self):
        from services import onboarding_service as onboarding
        self.product('contoso')
        with self.assertRaises(onboarding.OnboardingRefusal) as caught:
            onboarding.choose_product(self.db.session, self.user, new_name='Contoso')
        self.assertEqual(caught.exception.message, "A product named 'contoso' already exists.")
        self.assertEqual(self.names(), ['contoso'])

    def test_repository_discovery_review_refuses_a_case_only_duplicate(self):
        from services.scm_discovery_service import NEW_PORTFOLIO, DiscoveryRow, ci_identity, _resolve
        self.product('contoso')
        detail = {'id': 1, 'path_with_namespace': 'grp/app', 'namespace_full_path': 'grp', 'name': 'app',
                  'web_url': 'https://gitlab.example/grp/app', 'default_branch': 'main'}
        row = DiscoveryRow(detail=detail, ci=ci_identity(detail), portfolio_choice=NEW_PORTFOLIO,
                           portfolio_name='CONTOSO', project_name='grp-app', environment_name='Development')
        _resolve(self.db.session, row)
        self.assertEqual([e for e in row.errors if 'already exists' in e], ['Product "contoso" already exists; select it from the list.'])

    def test_the_refusal_is_translated(self):
        from flask_babel import force_locale
        from services.product_service import product_name_taken_message
        with self.app.test_request_context():
            with force_locale('tr'):
                self.assertEqual(product_name_taken_message('contoso'), "'contoso' adlı bir ürün zaten var.")


class ImportTestCase(sec14._ApiCase):
    """The shared API key, a Product "contoso" and no project (`_ApiCase`)."""

    def upload(self, portfolio_name):
        data = {'product_name': 'contoso-engine', 'engagement_name': 'Tag Release', 'environment': 'dev',
                'product_type_name': portfolio_name, 'scan_type': 'Trivy Scan', 'test_title': 'Trivy',
                'service': 'engine', 'close_old_findings': 'false', 'file': (io.BytesIO(self.trivy()), 'scan.json')}
        response = self.client.post('/api/v2/import-scan/', data=data, content_type='multipart/form-data',
                                    headers={'Authorization': f'Token {sec14.TOKEN}'})
        self.assertIn(response.status_code, (200, 201), response.get_json())

    def products(self):
        from models.native import NativeProduct
        self.db.session.expire_all()
        return {p.id: p.name for p in self.db.session.query(NativeProduct)}

    def test_apifort_in_capitals_lands_in_the_existing_product(self):
        from models.native import NativeProject
        self.upload('Contoso')
        self.assertEqual(sorted(self.products().values()), ['contoso'])
        project = self.db.session.query(NativeProject).filter_by(name='contoso-engine').one()
        self.assertEqual(self.products()[project.prod_type_id], 'contoso')

    def test_a_new_name_still_creates_the_product(self):
        self.upload('Driftwood')
        self.assertEqual(sorted(self.products().values()), ['Driftwood', 'contoso'])

    def test_the_lookups_ignore_case_and_an_exact_spelling_wins_over_a_twin(self):
        from services.import_service import find_named_target
        from services.product_service import find_product_by_name
        contoso_id = find_product_by_name(self.db.session, 'contoso').id
        self.assertEqual(find_named_target(self.db.session, 'x', 'Contoso').portfolio.id, contoso_id)
        self.assertEqual(find_product_by_name(self.db.session, 'CONTOSO').id, contoso_id)
        self.assertIsNone(find_product_by_name(self.db.session, 'nothing'))

        # A database that still holds both (the owner has not yet removed the twin): each spelling finds its own row.
        from models.native import NativeProduct
        self.db.session.execute(text(f'DROP INDEX {INDEX}'))
        twin = NativeProduct(name='Contoso')
        self.db.session.add(twin)
        self.db.session.commit()
        self.assertEqual(find_product_by_name(self.db.session, 'Contoso').id, twin.id)
        self.assertEqual(find_product_by_name(self.db.session, 'contoso').id, contoso_id)
        self.assertEqual(find_product_by_name(self.db.session, 'cONTOSO').id, contoso_id)     # the lower id


class MigrationTestCase(_Base):

    def _definition(self):
        return pg_support.index_definitions(self.db.session, 'n_product_type').get(INDEX)

    def _recorded(self):
        return self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :name"),
                                       {'name': MIGRATION}).scalar()

    def _as_before_263(self):
        self.db.session.execute(text(f'DROP INDEX IF EXISTS {INDEX}'))
        self.db.session.execute(text("DELETE FROM migration_history WHERE name = :name"), {'name': MIGRATION})
        self.db.session.commit()

    def _migrate(self):
        from services.migration_service import _migrate_263_product_name_lower_unique
        return _migrate_263_product_name_lower_unique(self.app)

    def test_it_builds_the_index_on_a_clean_table_and_a_rerun_is_a_no_op(self):
        from services.migration_service import RUN_FINISHED, run_migrations
        self.product('contoso')
        self._as_before_263()
        self.assertIsNone(self._definition())

        self.assertEqual(run_migrations(self.app), RUN_FINISHED)
        self.assertEqual(self._recorded(), 1)
        definition = self._definition()
        self.assertIn(f'CREATE UNIQUE INDEX {INDEX}', definition)
        self.assertIn('lower((name)::text)', definition)

        self.assertFalse(self._migrate())          # the catalog is read first: nothing is built again
        self.assertEqual(self._definition(), definition)

        # The case-sensitive constraint stays, and the database now refuses a case twin by the index.
        constraints = {row[0] for row in self.db.session.execute(text(
            "SELECT conname FROM pg_constraint WHERE conrelid = 'n_product_type'::regclass"))}
        self.assertIn('n_product_type_name_key', constraints)
        from models.native import NativeProduct
        self.db.session.add(NativeProduct(name='CONTOSO'))
        with self.assertRaises(IntegrityError) as refused:
            self.db.session.commit()
        self.db.session.rollback()
        from routes.dashboard import _violates_product_name
        self.assertTrue(_violates_product_name(refused.exception))

    def test_a_case_only_duplicate_is_logged_not_recorded_and_does_not_stop_the_run(self):
        from services.migration_service import RUN_FINISHED, run_migrations
        self._as_before_263()               # the index goes first: a database with twins has none
        first = self.product('contoso')
        second = self.product('Contoso')
        self.product('driftwood')
        first_id, second_id = first.id, second.id

        with self.assertLogs('services.migration_service', level='WARNING') as logs:
            outcome = run_migrations(self.app)
        self.assertEqual(outcome, RUN_FINISHED)                # the boot goes on
        warning = next(line for line in logs.output if '263:' in line and 'WARNING' in line)
        self.assertIn(f"'contoso' (#{first_id}), 'Contoso' (#{second_id})", warning)
        self.assertNotIn('driftwood', warning)
        self.assertEqual(self._recorded(), 0)                  # so the next boot tries again
        self.assertIsNone(self._definition())

        # The owner deletes the twin; the next boot applies it.
        self.db.session.execute(text('DELETE FROM n_product_type WHERE id = :id'), {'id': second_id})
        self.db.session.commit()
        self.assertEqual(run_migrations(self.app), RUN_FINISHED)
        self.assertEqual(self._recorded(), 1)
        self.assertIsNotNone(self._definition())
        self.assertEqual(self.names(), ['contoso', 'driftwood'])


if __name__ == '__main__':
    unittest.main()
