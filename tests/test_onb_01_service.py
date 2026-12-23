"""ONB-01 part 1: the onboarding service (internal plan ONB-01).

Run with `vm_pytest.sh --guard-lite <wt> onb01-p1 tests/test_onb_01_service.py tests/test_onb_01_wizard.py
tests/test_disc_01_gitlab_discovery.py -q -n 2`.

- the three presets (K3 a) are code constants whose names and (empty) options pass the definition service's own
  validators, and whose scanners have runner adapters;
- `preset_states` says why a preset cannot run here (Gitleaks is not in MANUAL_SCAN_SCANNERS by default);
  `create_presets` writes version 1 through `create_definition`, never writes a name the Project already has twice, and
  skips what cannot run;
- `checklist` reads the data in three states (nothing, half, everything) and the blocked repository step; a token only
  counts when it is live, has the `scan` scope and a row for the Project or its Product;
- `unfinished` lists the Projects with a repository address and no definition or no covering token, paged, in two
  queries however many Projects there are;
- `choose_product` is `/config/products/new`'s write: the same name rules, the creator's owner grant and the
  `create_product_type` audit row; an existing Product is chosen without a write.
"""
import os
import sys
import unittest
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support, sql_counter


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            for user_id, role in (('onb_admin', 'admin'), ('onb_secadmin', 'sec_admin')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            conn.execute(text('UPDATE manual_scan_job SET definition_id = NULL'))
            conn.execute(text('UPDATE scan_schedule SET definition_id = NULL'))
            conn.execute(text('DELETE FROM scan_definition_revision'))
            conn.execute(text('DELETE FROM scan_definition'))
            conn.execute(text('DELETE FROM api_token'))
            conn.execute(text("DELETE FROM audit_log WHERE action IN ('scan_definition_created', 'create_product_type', "
                              "'onboarding_step', 'create_api_token')"))
            conn.execute(text("DELETE FROM system_setting WHERE key = 'MANUAL_SCAN_SCANNERS'"))
        self.seq = 0

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- builders ----------------------------------------------------------------------------------------------------

    def user(self, user_id='onb_admin'):
        from models import User
        return self.db.session.get(User, user_id)

    def unique(self, stem):
        self.seq += 1
        return f'{stem}-{os.getpid()}-{self.seq}-{id(self) % 9973}'

    def product(self, name=None):
        from models.native import NativeProduct
        product = NativeProduct(name=name or self.unique('onb-product'))
        self.db.session.add(product)
        self.db.session.commit()
        return product

    def project(self, product=None, address=None, with_product=True):
        """A Project; with `address` its Environment carries that repository address."""
        from models.native import NativeEnvironment, NativeProject
        product = product if product is not None else (self.product() if with_product else None)
        project = NativeProject(name=self.unique('onb-project'), prod_type_id=product.id if product else None)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='Development', product_id=project.id,
                                              source_code_management_uri=address))
        self.db.session.commit()
        return project

    def scan_settings(self, scanners='Trivy,Gitleaks,Semgrep'):
        from services.settings_service import SettingsService
        SettingsService().set('MANUAL_SCAN_SCANNERS', scanners)

    def token(self, *, scopes='scan', project_ids=(), portfolio_ids=(), all_projects=False, active=True):
        from models import ApiToken
        from services.api_token_service import generate_api_token
        token, _raw = generate_api_token(self.unique('tok'), scopes, 'onb_admin@test.com', all_projects=all_projects,
                                         project_ids=project_ids, portfolio_ids=portfolio_ids)
        if not active:
            self.db.session.get(ApiToken, token.id).is_active = False
            self.db.session.commit()
        return token

    def audits(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id).all()


class PresetTestCase(_Base):

    def test_three_presets_with_empty_options(self):
        from services.scan_definition_presets import PRESETS
        self.assertEqual([(p.name, p.scanner, p.options) for p in PRESETS],
                         [('gitleaks-default', 'Gitleaks', {}), ('trivy-default', 'Trivy', {}),
                          ('semgrep-default', 'Semgrep', {})])

    def test_presets_pass_the_definition_validators_and_have_adapters(self):
        from services.k8s_scan_job_service import scanner_is_supported
        from services.scan_definition_presets import PRESETS, validate_preset
        for preset in PRESETS:
            self.assertEqual(validate_preset(preset), (preset.name, {}), preset.name)
            self.assertTrue(scanner_is_supported(preset.scanner), preset.scanner)
            self.assertTrue(preset.description)

    def test_states_say_why_a_scanner_cannot_run(self):
        from services import onboarding_service as onboarding
        project = self.project()
        states = {s['preset'].name: s for s in onboarding.preset_states(self.db.session, project.id)}
        self.assertTrue(states['trivy-default']['runnable'])
        for name in ('gitleaks-default', 'semgrep-default'):
            self.assertFalse(states[name]['runnable'], name)
            self.assertIn('MANUAL_SCAN_SCANNERS', states[name]['reason'])
        self.scan_settings()
        states = {s['preset'].name: s for s in onboarding.preset_states(self.db.session, project.id)}
        self.assertTrue(all(s['runnable'] and not s['exists'] for s in states.values()))

    def test_create_writes_three_definitions_and_never_twice(self):
        from models.manual_scan import ScanDefinition
        from services import onboarding_service as onboarding
        self.scan_settings()
        project = self.project()
        names = ['gitleaks-default', 'trivy-default', 'semgrep-default']
        first = onboarding.create_presets(self.db.session, self.user(), project.id, names)
        self.assertEqual([outcome for _p, outcome, _d in first], ['created'] * 3)
        rows = self.db.session.query(ScanDefinition).filter_by(project_id=project.id).all()
        self.assertEqual(sorted((r.name, r.scanner, r.version, r.options) for r in rows),
                         [('gitleaks-default', 'Gitleaks', 1, {}), ('semgrep-default', 'Semgrep', 1, {}),
                          ('trivy-default', 'Trivy', 1, {})])
        self.assertEqual(len(self.audits('scan_definition_created')), 3)
        again = onboarding.create_presets(self.db.session, self.user(), project.id, names)
        self.assertEqual([outcome for _p, outcome, _d in again], ['exists'] * 3)
        self.assertEqual(self.db.session.query(ScanDefinition).filter_by(project_id=project.id).count(), 3)
        self.assertEqual(len(self.audits('scan_definition_created')), 3)

    def test_a_name_in_other_case_counts_as_existing(self):
        from services import onboarding_service as onboarding
        from services import scan_definition_service as sds
        project = self.project()
        sds.create_definition(self.db.session, self.user(), project_id=project.id, name='Trivy-Default',
                              scanner='Trivy')
        outcome = onboarding.create_presets(self.db.session, self.user(), project.id, ['trivy-default'])
        self.assertEqual([o for _p, o, _d in outcome], ['exists'])

    def test_a_scanner_the_installation_cannot_run_is_skipped(self):
        from models.manual_scan import ScanDefinition
        from services import onboarding_service as onboarding
        project = self.project()
        outcome = onboarding.create_presets(self.db.session, self.user(), project.id,
                                            ['gitleaks-default', 'trivy-default'])
        self.assertEqual([(p.name, o) for p, o, _d in outcome],
                         [('gitleaks-default', 'unavailable'), ('trivy-default', 'created')])
        self.assertEqual(self.db.session.query(ScanDefinition).filter_by(project_id=project.id).count(), 1)

    def test_an_unknown_preset_is_refused(self):
        from services import onboarding_service as onboarding
        project = self.project()
        with self.assertRaises(onboarding.OnboardingRefusal):
            onboarding.create_presets(self.db.session, self.user(), project.id, ['no-such-preset'])


class ChecklistTestCase(_Base):

    def steps(self, project_id):
        from services import onboarding_service as onboarding
        self.db.session.expire_all()
        checklist = onboarding.checklist(self.db.session, project_id)
        return checklist, {step.key: step.status for step in checklist.steps}

    def test_unknown_project_is_none(self):
        from services import onboarding_service as onboarding
        self.assertIsNone(onboarding.checklist(self.db.session, 99999999))

    def test_nothing_done(self):
        project = self.project(with_product=False)
        with patch('services.scm_discovery_service.discovery_connections', return_value=[object()]):
            checklist, status = self.steps(project.id)
        self.assertEqual(status, {'product': 'missing', 'repository': 'missing', 'definitions': 'missing',
                                  'token': 'missing', 'ci': 'missing'})
        self.assertEqual(checklist.next_step.key, 'product')
        self.assertFalse(checklist.complete)

    def test_the_repository_step_is_blocked_without_a_connection(self):
        project = self.project()
        with patch('services.scm_discovery_service.discovery_connections', return_value=[]):
            checklist, status = self.steps(project.id)
        self.assertEqual(status['product'], 'done')
        self.assertEqual(status['repository'], 'blocked')
        self.assertEqual(checklist.next_step.key, 'repository')

    def test_half_done_resumes_at_the_definitions(self):
        project = self.project(address='https://gitlab.example/acme/api')
        checklist, status = self.steps(project.id)
        self.assertEqual((status['product'], status['repository'], status['definitions'], status['token']),
                         ('done', 'done', 'missing', 'missing'))
        self.assertEqual(checklist.next_step.key, 'definitions')
        self.assertEqual(checklist.step('repository').detail, 'https://gitlab.example/acme/api')

    def test_everything_done_leaves_only_the_snippet(self):
        from services import scan_definition_service as sds
        project = self.project(address='https://gitlab.example/acme/api')
        sds.create_definition(self.db.session, self.user(), project_id=project.id, name='trivy-default',
                              scanner='Trivy')
        token = self.token(project_ids=(project.id,))
        checklist, status = self.steps(project.id)
        self.assertEqual((status['product'], status['repository'], status['definitions'], status['token']),
                         ('done',) * 4)
        self.assertTrue(checklist.complete)
        self.assertEqual(checklist.next_step.key, 'ci')
        self.assertFalse(checklist.step('ci').derived)
        self.assertEqual([t[0] for t in checklist.tokens], [token.id])

    def test_only_a_live_scan_token_with_a_row_covers_the_project(self):
        project = self.project(address='https://gitlab.example/acme/api')
        other = self.project()
        self.token(scopes='scan_logs', project_ids=(project.id,))       # another scope
        self.token(scopes='read,import', project_ids=(project.id,))     # no scan scope
        self.token(scopes='scan', all_projects=True)                    # scan is never opened by all_projects
        self.token(scopes='scan', project_ids=(other.id,))              # another Project
        self.token(scopes='scan', project_ids=(project.id,), active=False)
        _checklist, status = self.steps(project.id)
        self.assertEqual(status['token'], 'missing')
        by_project = self.token(scopes='read,scan', project_ids=(project.id,))
        by_product = self.token(scopes='scan', portfolio_ids=(project.prod_type_id,))
        checklist, status = self.steps(project.id)
        self.assertEqual(status['token'], 'done')
        self.assertEqual({t[0] for t in checklist.tokens}, {by_project.id, by_product.id})


class UnfinishedTestCase(_Base):

    def listed(self, **kwargs):
        from services import onboarding_service as onboarding
        self.db.session.expire_all()
        rows, total = onboarding.unfinished(self.db.session, **kwargs)
        return {row['project_id']: row for row in rows}, total

    def test_lists_only_projects_with_an_address_and_a_gap(self):
        from services import scan_definition_service as sds
        no_address = self.project()
        bare = self.project(address='https://gitlab.example/a/bare')
        defined = self.project(address='https://gitlab.example/a/defined')
        tokened = self.project(address='https://gitlab.example/a/tokened')
        done = self.project(address='https://gitlab.example/a/done')
        for project in (defined, done):
            sds.create_definition(self.db.session, self.user(), project_id=project.id, name='trivy-default',
                                  scanner='Trivy')
        self.token(project_ids=(tokened.id,))
        self.token(portfolio_ids=(done.prod_type_id,))
        rows, _total = self.listed(limit=1000)
        self.assertNotIn(no_address.id, rows)
        self.assertNotIn(done.id, rows)
        self.assertEqual((rows[bare.id]['has_definitions'], rows[bare.id]['has_token']), (False, False))
        self.assertEqual((rows[defined.id]['has_definitions'], rows[defined.id]['has_token']), (True, False))
        self.assertEqual((rows[tokened.id]['has_definitions'], rows[tokened.id]['has_token']), (False, True))

    def test_a_project_drops_off_when_both_exist(self):
        from services import scan_definition_service as sds
        project = self.project(address='https://gitlab.example/a/finishing')
        rows, _total = self.listed(limit=1000)
        self.assertIn(project.id, rows)
        sds.create_definition(self.db.session, self.user(), project_id=project.id, name='trivy-default',
                              scanner='Trivy')
        self.token(project_ids=(project.id,))
        rows, _total = self.listed(limit=1000)
        self.assertNotIn(project.id, rows)

    def test_a_deleted_definition_does_not_count(self):
        from services import scan_definition_service as sds
        project = self.project(address='https://gitlab.example/a/deleted')
        self.token(project_ids=(project.id,))
        definition = sds.create_definition(self.db.session, self.user(), project_id=project.id,
                                           name='trivy-default', scanner='Trivy')
        rows, _total = self.listed(limit=1000)
        self.assertNotIn(project.id, rows)
        sds.delete_definition(self.db.session, self.user(), definition.id)
        rows, _total = self.listed(limit=1000)
        self.assertEqual((rows[project.id]['has_definitions'], rows[project.id]['has_token']), (False, True))

    def test_pages_and_two_statements(self):
        from services import onboarding_service as onboarding
        for n in range(5):
            self.project(address=f'https://gitlab.example/a/page{n}')
        every, total = self.listed(limit=1000)
        self.assertGreaterEqual(total, 5)
        self.assertEqual(total, len(every))
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as statements:
            page, _ = onboarding.unfinished(self.db.session, limit=2, offset=2)
        self.assertEqual(len(page), 2)
        self.assertEqual(len(statements), 2, statements)
        newest_first = sorted(every, reverse=True)
        self.assertEqual([row['project_id'] for row in page], newest_first[2:4])


class ChooseProductTestCase(_Base):

    def test_a_new_product_gets_the_owner_grant_and_the_audit_row(self):
        from models.native import NativeProduct, NativeProductMember
        from services import onboarding_service as onboarding
        name = self.unique('northwind')
        choice = onboarding.choose_product(self.db.session, self.user(), new_name=f'  {name}  ')
        self.assertTrue(choice.created)
        product = self.db.session.query(NativeProduct).filter_by(name=name).one()
        member = self.db.session.query(NativeProductMember).filter_by(product_type_id=product.id).one()
        self.assertEqual((member.user_id, member.access_level, member.granted_by),
                         ('onb_admin', 'owner', 'product_creation'))
        audit = [a for a in self.audits('create_product_type') if a.target_id == str(product.id)]
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0].detail, f'Created product {name}')

    def test_an_existing_product_is_chosen_without_a_write(self):
        from models.native import NativeProduct
        from services import onboarding_service as onboarding
        product = self.product()
        before = self.db.session.query(NativeProduct).count()
        choice = onboarding.choose_product(self.db.session, self.user(), product_id=str(product.id))
        self.assertEqual((choice.product.id, choice.created), (product.id, False))
        self.assertEqual(self.db.session.query(NativeProduct).count(), before)
        self.assertEqual(self.audits('create_product_type'), [])

    def test_refusals_are_the_product_services_sentences(self):
        from services import onboarding_service as onboarding
        taken = self.product()
        for kwargs, fragment in (({'new_name': ''}, 'required'),
                                 ({'new_name': taken.name}, 'already exists'),
                                 ({'new_name': 'x' * 256}, 'too long'),
                                 ({'new_name': 'a\nb'}, 'control'),
                                 ({'product_id': '999999999'}, 'no longer exists'),
                                 ({'product_id': '²'}, 'no longer exists')):
            with self.assertRaises(onboarding.OnboardingRefusal, msg=str(kwargs)) as caught:
                onboarding.choose_product(self.db.session, self.user(), **kwargs)
            self.assertIn(fragment, caught.exception.message, kwargs)
            self.assertEqual(caught.exception.status, 400)

    def test_a_capitalisation_twin_is_refused_naming_the_existing_product(self):
        # PRODUCT-NAME-CI-01: the twin is no longer created with a warning.
        from models.native import NativeProduct
        from services import onboarding_service as onboarding
        name = self.unique('Contoso')
        self.product(name=name)
        before = self.db.session.query(NativeProduct).count()
        with self.assertRaises(onboarding.OnboardingRefusal) as caught:
            onboarding.choose_product(self.db.session, self.user(), new_name=name.lower())
        self.assertIn(f"'{name}'", caught.exception.message)
        self.assertEqual(self.db.session.query(NativeProduct).count(), before)


class ProductServiceMoveTestCase(_Base):
    """`routes/config.py` keeps its behaviour: the helpers it used to hold now live in `services/product_service`."""

    def test_the_helpers_moved_and_the_route_calls_them(self):
        import inspect
        from routes import config
        from services import product_service
        source = inspect.getsource(config)
        for old in ('def _parse_product_name', 'def _product_name_taken(', 'def _near_product_name'):
            self.assertNotIn(old, source)
        self.assertIn('product_service.parse_product_name', source)
        self.assertEqual(product_service.parse_product_name(' Acme ')[0], 'Acme')
        self.assertEqual(config._product_name_taken_message('Acme'), product_service.product_name_taken_message('Acme'))


if __name__ == '__main__':
    unittest.main()
