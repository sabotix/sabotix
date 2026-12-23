"""ONB-01 part 1: the onboarding wizard's routes, the Product and repository steps.

Plan: internal plan ONB-01. Run with `vm_pytest.sh --guard-lite <wt> onb01-p1
tests/test_onb_01_service.py tests/test_onb_01_wizard.py tests/test_disc_01_gitlab_discovery.py -q -n 2`.

- K1 a: an admin and a sec_admin run the wizard; a Project owner, a developer and a viewer get 403 on every page, a
  signed-out request is sent to sign in;
- step 1: a new Product is made the way `/config/products/new` makes it (owner grant, `create_product_type` audit
  row) or an existing one is chosen; each leaves an `onboarding_step` row; a refused name writes nothing;
- step 2: the repository is found on the host (a fake GitLab), the review writes nothing, saving writes Project,
  Environment and the host's address in one transaction with discovery's audit row and an `onboarding_step` row; an
  address typed into the form never reaches the database; an address on another host is refused before any request;
  a name that lives in another Product, a missing repository and a failed read write nothing;
- the checklist and `/onboarding?project_id=` resume from the data;
- part 2: the presets step (three definitions at version 1 with audit, a second pass creates nothing, a scanner this
  installation cannot run is grey), the token step (shown once, `no-store`, `scan` scope with a row for the Project only,
  no value in any audit row, a taken name makes nothing), the CI step (snippet, subset, Environment, download, "done"
  audit) and the result page (links, the CI wizard deep link, read only), plus one walk from a repository to the result.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

HOST = 'https://gitlab.onb.test'


def detail(pid, path, web_url=None):
    return {'id': pid, 'path_with_namespace': path, 'namespace_full_path': path.rsplit('/', 1)[0],
            'name': path.rsplit('/', 1)[-1], 'web_url': web_url or f'{HOST}/{path}', 'default_branch': 'main'}


class FakeGitLab:
    """What the wizard reads: one project by path. Records every request so a test can say none was made."""
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = HOST

    def __init__(self, *projects):
        self.projects = list(projects)
        self.requests = []
        self.fail = False

    def get_project_detail(self, token, path_or_id):
        self.requests.append(path_or_id)
        if self.fail:
            raise RuntimeError('boom: https://secret-host.internal/api/v4 token=glpat-leak')
        for project in self.projects:
            if path_or_id in (project['id'], project['path_with_namespace']):
                return project
        return None


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeProduct, NativeProject, NativeProjectMember
            for user_id, role in (('wiz_admin', 'admin'), ('wiz_secadmin', 'sec_admin'), ('wiz_dev', 'user'),
                                  ('wiz_owner', 'user'), ('wiz_viewer', 'viewer')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role, user.locale = role, 'en'
                db.session.add(user)
            product = NativeProduct(name='wizard-seed')
            db.session.add(product)
            db.session.flush()
            project = NativeProject(name='wizard-seed-project', prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=project.id, user_id='wiz_owner', access_level='owner'))
            cls.seed_product, cls.seed_project = product.id, project.id
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.client = self.app.test_client()
        self.seq = 0
        patcher = mock.patch('utils.auth.get_gitlab_token', return_value='glpat-test')
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def login(self, user_id='wiz_admin'):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    def unique(self, stem):
        self.seq += 1
        return f'{stem}{os.getpid()}x{self.seq}x{id(self) % 9973}'

    def gitlab(self, *projects):
        fake = FakeGitLab(*projects)
        self.app.config['GITLAB_SERVICE'] = fake
        return fake

    def counts(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.db.session.expire_all()
        return tuple(self.db.session.query(m).count() for m in (NativeProduct, NativeProject, NativeEnvironment))

    def audits(self, action, target_id=None):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        query = self.db.session.query(AuditLog).filter(AuditLog.action == action)
        if target_id is not None:
            query = query.filter(AuditLog.target_id == str(target_id))
        return query.order_by(AuditLog.id).all()

    def make_product(self, name=None):
        from models.native import NativeProduct
        product = NativeProduct(name=name or self.unique('wizprod'))
        self.db.session.add(product)
        self.db.session.commit()
        return product

    def repository_form(self, product, path, step='lookup', **extra):
        form = {'product_id': str(product.id), 'repository': path, 'step': step}
        form.update(extra)
        return form


class RolesTestCase(_Base):

    def pages(self):
        return [('GET', '/onboarding'), ('GET', '/onboarding/product'),
                ('GET', f'/onboarding/repository?product_id={self.seed_product}'),
                ('GET', f'/onboarding/{self.seed_project}'), ('POST', '/onboarding/product'),
                ('POST', '/onboarding/repository')]

    def test_owner_developer_and_viewer_get_403_everywhere(self):
        for user_id in ('wiz_owner', 'wiz_dev', 'wiz_viewer'):
            self.login(user_id)
            for method, url in self.pages():
                response = self.client.open(url, method=method, data={'name': 'x', 'product_id': 'new'})
                self.assertEqual(response.status_code, 403, (user_id, method, url))

    def test_a_forbidden_post_writes_nothing(self):
        before = self.counts()
        self.login('wiz_owner')
        self.assertEqual(self.client.post('/onboarding/product', data={'product_id': 'new', 'name': 'sneaky'})
                         .status_code, 403)
        self.assertEqual(self.counts(), before)

    def test_signed_out_goes_to_sign_in(self):
        for method, url in self.pages():
            response = self.client.open(url, method=method)
            self.assertIn(response.status_code, (301, 302, 401), (method, url))

    def test_admin_and_sec_admin_open_the_pages(self):
        self.gitlab()
        for user_id in ('wiz_admin', 'wiz_secadmin'):
            self.login(user_id)
            for url in ('/onboarding', '/onboarding/product', f'/onboarding/repository?product_id={self.seed_product}',
                        f'/onboarding/{self.seed_project}'):
                self.assertEqual(self.client.get(url).status_code, 200, (user_id, url))

    def test_the_products_page_links_to_the_wizard(self):
        self.login('wiz_admin')
        body = self.client.get('/config/products').get_data(as_text=True)
        self.assertIn('data-onboarding-entry', body)
        self.assertIn('/onboarding', body)


class ProductStepTestCase(_Base):

    def test_a_new_product_is_created_and_the_wizard_moves_on(self):
        from models.native import NativeProduct, NativeProductMember
        name = self.unique('northwind')
        self.login()
        response = self.client.post('/onboarding/product', data={'product_id': 'new', 'name': name})
        product = self.db.session.query(NativeProduct).filter_by(name=name).one()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/onboarding/repository?product_id={product.id}'))
        member = self.db.session.query(NativeProductMember).filter_by(product_type_id=product.id).one()
        self.assertEqual((member.user_id, member.access_level), ('wiz_admin', 'owner'))
        self.assertEqual(len(self.audits('create_product_type', product.id)), 1)
        steps = self.audits('onboarding_step', product.id)
        self.assertEqual(len(steps), 1)
        self.assertEqual((steps[0].target_type, steps[0].detail), ('product_type', f'step=1 product created {name}'))

    def test_an_existing_product_is_chosen_without_a_new_row(self):
        product = self.make_product()
        before = self.counts()
        self.login('wiz_secadmin')
        response = self.client.post('/onboarding/product', data={'product_id': str(product.id), 'name': 'ignored'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'product_id={product.id}'))
        self.assertEqual(self.counts(), before)
        self.assertEqual(self.audits('create_product_type', product.id), [])
        self.assertEqual(len(self.audits('onboarding_step', product.id)), 1)

    def test_a_refused_name_writes_nothing_and_says_why(self):
        taken = self.make_product()
        before = self.counts()
        self.login()
        for name, fragment in (('', 'required'), (taken.name, 'already exists'), ('a​b', 'invisible')):
            response = self.client.post('/onboarding/product', data={'product_id': 'new', 'name': name})
            self.assertEqual(response.status_code, 400, name)
            self.assertIn(fragment, response.get_data(as_text=True))
        self.assertEqual(self.counts(), before)

    def test_a_missing_product_is_refused(self):
        # SELECTOR-STD-01 P10 (A11): the id is asked of the picker's set before anything is made or recorded: an id that
        # names no Product (or is no number) is a 404, never a form error.
        self.login()
        before = self.counts()
        for posted in ('987654321', '²', '-1', 'abc'):
            response = self.client.post('/onboarding/product', data={'product_id': posted})
            self.assertEqual(response.status_code, 404, posted)
        self.assertEqual(self.counts(), before)

    def test_the_repository_step_needs_a_real_product(self):
        self.login()
        self.assertEqual(self.client.get('/onboarding/repository').status_code, 404)
        self.assertEqual(self.client.get('/onboarding/repository?product_id=987654321').status_code, 404)


class RepositoryStepTestCase(_Base):

    def lookup(self, product, path, **extra):
        self.login()
        return self.client.post('/onboarding/repository', data=self.repository_form(product, path, **extra))

    def save(self, product, path, **extra):
        self.login()
        return self.client.post('/onboarding/repository', data=self.repository_form(product, path, 'apply', **extra))

    def test_the_lookup_shows_the_ci_names_and_writes_nothing(self):
        path = f"acme/{self.unique('billing')}"
        self.gitlab(detail(7001, path))
        product = self.make_product()
        before = self.counts()
        response = self.lookup(product, path)
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200, body[:400])
        self.assertIn('data-onboarding-review', body)
        self.assertIn(f"acme-{path.split('/')[1]}", body)
        self.assertIn('value="Development"', body)
        self.assertEqual(self.counts(), before)
        self.assertEqual(self.audits('gitlab_discovery_import', 7001), [])

    def test_saving_writes_project_environment_and_the_hosts_address_in_one_go(self):
        from models.native import NativeEnvironment, NativeProject
        path = f"acme/{self.unique('billing')}"
        self.gitlab(detail(7002, path))
        product = self.make_product()
        before = self.counts()
        response = self.save(product, f'{HOST}/{path}.git')           # an address with `.git` is the same repository
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:400])
        project = self.db.session.query(NativeProject).filter_by(name=f"acme-{path.split('/')[1]}").one()
        self.assertTrue(response.headers['Location'].endswith(f'/onboarding/{project.id}'))
        self.assertEqual(project.prod_type_id, product.id)
        env = self.db.session.query(NativeEnvironment).filter_by(product_id=project.id).one()
        self.assertEqual((env.name, env.source_code_management_uri, env.scm_repository_id),
                         ('Development', f'{HOST}/{path}', '7002'))
        self.assertEqual(self.counts(), (before[0], before[1] + 1, before[2] + 1))
        imports = self.audits('gitlab_discovery_import', 7002)
        self.assertEqual(len(imports), 1)
        self.assertIn(f"-> {product.name} / {project.name} / Development", imports[0].detail)
        steps = self.audits('onboarding_step', project.id)
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].target_type, 'product')
        self.assertTrue(steps[0].detail.startswith('step=2 repository '))

    def test_a_typed_address_never_reaches_the_database(self):
        from models.native import NativeEnvironment, NativeProject
        path = f"acme/{self.unique('typed')}"
        self.gitlab(detail(7003, path))
        product = self.make_product()
        response = self.save(product, path, web_url='https://evil.example/x', source_code_management_uri='https://evil.example/y',
                             scm_uri='https://evil.example/z')
        self.assertEqual(response.status_code, 302)
        project = self.db.session.query(NativeProject).filter_by(name=f"acme-{path.split('/')[1]}").one()
        env = self.db.session.query(NativeEnvironment).filter_by(product_id=project.id).one()
        self.assertEqual(env.source_code_management_uri, f'{HOST}/{path}')

    def test_an_address_on_another_host_is_refused_before_any_request(self):
        fake = self.gitlab(detail(7004, 'acme/other'))
        product = self.make_product()
        before = self.counts()
        for step in ('lookup', 'apply'):
            response = self.login() or self.client.post(
                '/onboarding/repository', data=self.repository_form(product, 'https://evil.example/acme/other', step))
            self.assertEqual(response.status_code, 400)
        self.assertEqual(fake.requests, [])
        self.assertEqual(self.counts(), before)

    def test_a_single_segment_is_not_a_repository(self):
        fake = self.gitlab()
        response = self.lookup(self.make_product(), 'acme')
        self.assertEqual(response.status_code, 400)
        self.assertEqual(fake.requests, [])

    def test_a_repository_the_host_does_not_show_is_not_found(self):
        self.gitlab()
        product = self.make_product()
        before = self.counts()
        response = self.save(product, 'acme/ghost')
        self.assertEqual(response.status_code, 404)
        self.assertIn('GitLab does not show this project', response.get_data(as_text=True))
        self.assertEqual(self.counts(), before)

    def test_a_failed_read_shows_a_reference_never_the_exception(self):
        fake = self.gitlab(detail(7005, 'acme/down'))
        fake.fail = True
        product = self.make_product()
        before = self.counts()
        response = self.save(product, 'acme/down')
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 502)
        self.assertNotIn('secret-host.internal', body)
        self.assertNotIn('glpat-leak', body)
        self.assertEqual(self.counts(), before)

    def test_a_project_name_that_lives_in_another_product_blocks_the_save(self):
        from models.native import NativeProject
        path = f"acme/{self.unique('clash')}"
        self.gitlab(detail(7006, path))
        elsewhere = self.make_product()
        clash = NativeProject(name=f"acme-{path.split('/')[1]}", prod_type_id=elsewhere.id)
        self.db.session.add(clash)
        self.db.session.commit()
        product = self.make_product()
        before = self.counts()
        response = self.save(product, path)
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 400)
        self.assertIn('already exists in product', body)
        self.assertEqual(self.counts(), before)
        self.assertEqual(self.audits('gitlab_discovery_import', 7006), [])

    def test_a_second_pass_duplicates_nothing(self):
        path = f"acme/{self.unique('twice')}"
        self.gitlab(detail(7007, path))
        product = self.make_product()
        self.assertEqual(self.save(product, path).status_code, 302)
        after_first = self.counts()
        self.assertEqual(self.save(product, path).status_code, 302)
        self.assertEqual(self.counts(), after_first)

    def test_a_chosen_project_is_prefilled_and_extended_not_duplicated(self):
        from models.native import NativeEnvironment, NativeProject
        path = f"acme/{self.unique('known')}"
        self.gitlab(detail(7008, path))
        product = self.make_product()
        project = NativeProject(name='customer-chosen-name', prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.commit()
        self.login()
        page = self.client.get(f'/onboarding/repository?product_id={product.id}&project_id={project.id}')
        self.assertIn('customer-chosen-name', page.get_data(as_text=True))
        before = self.counts()
        response = self.save(product, path, project='customer-chosen-name', environment='Staging')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.counts(), (before[0], before[1], before[2] + 1))
        env = self.db.session.query(NativeEnvironment).filter_by(product_id=project.id, name='Staging').one()
        self.assertEqual(env.source_code_management_uri, f'{HOST}/{path}')

    def test_a_different_address_on_an_existing_environment_changes_only_when_ticked(self):
        from models.native import NativeEnvironment, NativeProject
        path = f"acme/{self.unique('moved')}"
        self.gitlab(detail(7009, path))
        product = self.make_product()
        project = NativeProject(name=f"acme-{path.split('/')[1]}", prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='Development', product_id=project.id,
                                              source_code_management_uri=f'{HOST}/old/place'))
        self.db.session.commit()
        review = self.lookup(product, path).get_data(as_text=True)
        self.assertIn('data-scm-differs', review)
        self.assertEqual(self.save(product, path).status_code, 302)
        env = self.db.session.query(NativeEnvironment).filter_by(product_id=project.id).one()
        self.db.session.refresh(env)
        self.assertEqual(env.source_code_management_uri, f'{HOST}/old/place')
        self.assertEqual(self.save(product, path, update_scm='1').status_code, 302)
        self.db.session.refresh(env)
        self.assertEqual(env.source_code_management_uri, f'{HOST}/{path}')

    def test_an_unknown_connection_is_a_400(self):
        self.gitlab()
        self.login()
        response = self.client.get(f'/onboarding/repository?product_id={self.seed_product}&connection=nope')
        self.assertEqual(response.status_code, 400)
        self.assertIn('switched off', response.get_data(as_text=True))

    def test_no_source_says_so_instead_of_failing(self):
        self.app.config['GITLAB_SERVICE'] = None
        self.login()
        response = self.client.get(f'/onboarding/repository?product_id={self.seed_product}')
        self.assertEqual(response.status_code, 200)
        self.assertIn('onboarding-no-source', response.get_data(as_text=True))


class ResumeTestCase(_Base):

    def test_the_checklist_resumes_from_the_data_and_the_list_shows_the_project(self):
        path = f"acme/{self.unique('resume')}"
        self.gitlab(detail(7010, path))
        product = self.make_product()
        self.login()
        saved = self.client.post('/onboarding/repository',
                                 data={'product_id': str(product.id), 'repository': path, 'step': 'apply'})
        self.assertEqual(saved.status_code, 302)
        result_url = saved.headers['Location']
        project_id = int(result_url.rsplit('/', 1)[1])
        page = self.client.get(result_url).get_data(as_text=True)
        for key, status in (('product', 'done'), ('repository', 'done'), ('definitions', 'missing'),
                            ('token', 'missing')):
            self.assertIn(f'data-step="{key}" data-status="{status}"', page)
        self.assertIn('data-onboarding-continue', page)
        resume = self.client.get(f'/onboarding?project_id={project_id}')
        self.assertEqual((resume.status_code, resume.headers['Location']), (302, result_url))
        self.assertEqual(self.client.get('/onboarding?project_id=987654321').status_code, 404)
        listing = self.client.get('/onboarding').get_data(as_text=True)
        self.assertIn(f'data-project-id="{project_id}"', listing)

    def test_a_project_without_an_address_is_not_listed(self):
        self.login()
        self.assertNotIn(f'data-project-id="{self.seed_project}"', self.client.get('/onboarding').get_data(as_text=True))

    def test_an_unknown_project_is_a_404(self):
        self.login()
        self.assertEqual(self.client.get('/onboarding/987654321').status_code, 404)


# -- part 2: definitions, token, CI snippet, result ---------------------------------------------------------------------

class _Part2(_Base):
    """A Project with an Environment that has a repository address, all three scanners enabled."""

    ADDRESS = f'{HOST}/acme/onb-p2'

    def setUp(self):
        super().setUp()
        from services.settings_service import SettingsService
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,Gitleaks,Semgrep')
        SettingsService().set('MANUAL_SCAN_ENABLED', 'true')
        SettingsService().set('DASHBOARD_URL', 'https://secops.onb.test')
        self.product = self.make_product()
        self.project = self.make_project(self.product)
        self.environment_id = self.last_environment_id

    def tearDown(self):
        # Before the base class pops the application context: the reset needs it.
        self.reset_settings()
        super().tearDown()

    def reset_settings(self):
        from sqlalchemy import text
        self.db.session.rollback()
        self.db.session.execute(text("DELETE FROM system_setting WHERE key IN ('MANUAL_SCAN_SCANNERS', "
                                     "'MANUAL_SCAN_ENABLED', 'DASHBOARD_URL')"))
        self.db.session.commit()

    def make_project(self, product, address=ADDRESS):
        from models.native import NativeEnvironment, NativeProject
        project = NativeProject(name=self.unique('onbp2'), prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name='Development', product_id=project.id, source_code_management_uri=address)
        self.db.session.add(environment)
        self.db.session.commit()
        self.last_environment_id = environment.id
        return project

    def definitions(self, project=None):
        from models.manual_scan import ScanDefinition
        self.db.session.expire_all()
        return (self.db.session.query(ScanDefinition)
                .filter(ScanDefinition.project_id == (project or self.project).id,
                        ScanDefinition.deleted_at.is_(None)).order_by(ScanDefinition.name).all())

    def post_presets(self, names, project=None):
        return self.client.post(f'/onboarding/{(project or self.project).id}/definitions', data={'preset': names})

    def tokens_named(self, name):
        from models import ApiToken
        self.db.session.expire_all()
        return self.db.session.query(ApiToken).filter(ApiToken.name == name).all()

    def all_audit_text(self):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return '\n'.join(f'{a.action} {a.target_id} {a.detail}' for a in self.db.session.query(AuditLog).all())


PRESET_NAMES = ['gitleaks-default', 'trivy-default', 'semgrep-default']


class DefinitionsStepTestCase(_Part2):

    def test_the_page_offers_the_three_presets_ticked(self):
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        for name in PRESET_NAMES:
            self.assertIn(f'data-preset="{name}" data-exists="no" data-runnable="yes"', page)
        self.assertEqual(page.count('name="preset"'), 3)

    def test_saving_writes_three_definitions_at_version_one_with_audit_and_goes_to_the_token_step(self):
        from services import scan_definition_service as sds
        self.login()
        response = self.post_presets(PRESET_NAMES)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/onboarding/{self.project.id}/token'))
        rows = self.definitions()
        self.assertEqual([(d.name, d.scanner, d.version, d.options) for d in rows],
                         [('gitleaks-default', 'Gitleaks', 1, {}), ('semgrep-default', 'Semgrep', 1, {}),
                          ('trivy-default', 'Trivy', 1, {})])
        created = [a for a in self.audits(sds.AUDIT_ACTIONS['created']) if a.target_id in {str(d.id) for d in rows}]
        self.assertEqual(len(created), 3)
        steps = self.audits('onboarding_step', self.project.id)
        self.assertEqual(len(steps), 1)
        self.assertIn('step=3 definitions', steps[0].detail)

    def test_a_second_pass_creates_nothing_again(self):
        self.login()
        self.post_presets(PRESET_NAMES)
        before = [d.id for d in self.definitions()]
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        self.assertEqual(page.count('data-exists="yes"'), 3)
        again = self.post_presets(PRESET_NAMES)
        self.assertEqual(again.status_code, 302)
        self.assertEqual([d.id for d in self.definitions()], before)
        self.assertEqual(len(self.audits('onboarding_step', self.project.id)), 1)

    def make_template(self, name, scanner='Trivy', **kwargs):
        """ONB-01-F1: a SCANCFG-02 template of the test Product."""
        from models import User
        from services import scan_definition_service as sds
        return sds.create_definition(self.db.session, self.db.session.get(User, 'wiz_admin'),
                                     product_type_id=self.product.id, name=name, scanner=scanner, options={}, **kwargs)

    def test_a_product_template_of_a_preset_name_is_shown_as_inherited_and_makes_no_row(self):
        self.make_template('trivy-default')
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        self.assertIn('data-preset="trivy-default" data-exists="no" data-runnable="yes" data-inherited="yes"', page)
        self.assertIn('data-preset="semgrep-default" data-exists="no" data-runnable="yes" data-inherited="no"', page)
        self.assertEqual(page.count('name="preset"'), 3)
        self.assertEqual(page.count('data-inherited="yes"'), 1)
        self.assertIn('Inherited from the Product', page)
        self.assertNotIn('data-product-templates', page)       # the only template is a preset, shown above
        response = self.post_presets(PRESET_NAMES)
        self.assertEqual(response.status_code, 302)
        self.assertEqual([d.name for d in self.definitions()], ['gitleaks-default', 'semgrep-default'])
        self.assertEqual(self.audits('onboarding_step', self.project.id)[0].detail.count('trivy-default'), 0)

    def test_a_posted_inherited_preset_alone_creates_nothing(self):
        self.make_template('trivy-default')
        self.login()
        self.assertEqual(self.post_presets(['trivy-default']).status_code, 302)
        self.assertEqual(self.definitions(), [])

    def test_the_products_other_templates_are_listed_read_only(self):
        self.make_template('team-baseline', scanner='Semgrep')
        self.make_template('off-one', enabled=False)
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        self.assertIn('data-product-templates', page)
        self.assertIn('data-template="team-baseline"', page)
        self.assertIn('data-template="off-one"', page)
        self.assertIn('Turned off', page)
        self.assertEqual(self.post_presets(PRESET_NAMES).status_code, 302)
        self.assertEqual(len(self.definitions()), 3)           # templates are never copied

    def test_a_project_row_of_the_template_name_is_an_override_not_a_second_inherit(self):
        from models import User
        from services import scan_definition_service as sds
        admin = self.db.session.get(User, 'wiz_admin')
        self.make_template('trivy-default')
        self.make_template('team-baseline', scanner='Semgrep')
        for name, scanner in (('Trivy-Default', 'Trivy'), ('Team-Baseline', 'Semgrep')):
            sds.create_definition(self.db.session, admin, project_id=self.project.id, name=name, scanner=scanner,
                                  options={})
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        self.assertIn('data-preset="trivy-default" data-exists="yes" data-runnable="yes" data-inherited="no"', page)
        self.assertIn('Overridden here', page)

    def test_another_products_templates_are_not_offered(self):
        from models.native import NativeProduct
        other = NativeProduct(name=self.unique('other-prod'))
        self.db.session.add(other)
        self.db.session.commit()
        from models import User
        from services import scan_definition_service as sds
        sds.create_definition(self.db.session, self.db.session.get(User, 'wiz_admin'), product_type_id=other.id,
                              name='trivy-default', scanner='Trivy', options={})
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        self.assertNotIn('Inherited from the Product', page)
        self.assertNotIn('data-product-templates', page)
        self.post_presets(['trivy-default'])
        self.assertEqual([d.name for d in self.definitions()], ['trivy-default'])

    def test_a_scanner_the_installation_cannot_run_is_grey_and_not_created(self):
        from services.settings_service import SettingsService
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,Semgrep')
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        self.assertIn('data-preset="gitleaks-default" data-exists="no" data-runnable="no"', page)
        self.assertIn('data-preset-reason', page)
        self.assertIn('MANUAL_SCAN_SCANNERS', page)
        self.post_presets(PRESET_NAMES)
        self.assertEqual([d.name for d in self.definitions()], ['semgrep-default', 'trivy-default'])

    def test_an_unknown_preset_is_a_400_and_writes_nothing(self):
        self.login()
        response = self.post_presets(['trivy-default', 'made-up'])
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.definitions(), [])
        self.assertEqual(self.audits('onboarding_step', self.project.id), [])

    def test_manual_scan_off_is_said_on_the_page(self):
        from services.settings_service import SettingsService
        SettingsService().set('MANUAL_SCAN_ENABLED', 'false')
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/definitions').get_data(as_text=True)
        self.assertIn('onboarding-manual-scan-off', page)

    def test_a_forbidden_role_writes_nothing(self):
        self.login('wiz_owner')
        self.assertEqual(self.post_presets(PRESET_NAMES).status_code, 403)
        self.assertEqual(self.client.get(f'/onboarding/{self.project.id}/definitions').status_code, 403)
        self.assertEqual(self.definitions(), [])


class TokenStepTestCase(_Part2):

    def issue(self, name=None, project=None):
        project = project or self.project
        return self.client.post(f'/onboarding/{project.id}/token',
                                data={'token_name': f'onb-{project.name}' if name is None else name})

    @staticmethod
    def raw_of(response):
        return response.get_data(as_text=True).split('data-token-value>')[1].split('<')[0]

    def test_the_page_suggests_the_name_and_names_the_variable(self):
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/token').get_data(as_text=True)
        self.assertIn(f'value="onb-{self.project.name}"', page)
        self.assertIn('SECOPS_SCAN_TOKEN', page)
        self.assertNotIn('data-token-issued', page)

    def test_the_token_is_shown_once_no_store_with_the_scan_scope_on_this_project_only(self):
        from models import ApiTokenScope
        self.login()
        response = self.issue()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        page = response.get_data(as_text=True)
        self.assertIn('data-token-issued', page)
        raw = self.raw_of(response)
        self.assertTrue(raw.startswith('sec_live_'))
        self.assertIn('SECOPS_SCAN_TOKEN', page)
        (token,) = self.tokens_named(f'onb-{self.project.name}')
        self.assertEqual(token.scopes, 'scan')
        self.assertTrue(token.is_active)
        self.assertFalse(token.all_projects)
        rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=token.id).all()
        self.assertEqual([(r.project_id, r.portfolio_id) for r in rows], [(self.project.id, None)])
        # Open again: never shown, here or on the API Tokens page.
        again = self.client.get(f'/onboarding/{self.project.id}/token')
        self.assertNotIn(raw, again.get_data(as_text=True))
        self.assertNotIn(raw, self.client.get('/config/api-tokens').get_data(as_text=True))

    def test_the_raw_value_is_in_no_audit_row_and_the_token_has_its_own_row(self):
        self.login()
        raw = self.raw_of(self.issue())
        text = self.all_audit_text()
        self.assertNotIn(raw, text)
        self.assertNotIn(raw[len('sec_live_'):], text)
        (token,) = self.tokens_named(f'onb-{self.project.name}')
        created = self.audits('create_api_token', token.id)
        self.assertEqual(len(created), 1)
        self.assertIn("scopes 'scan'", created[0].detail)
        self.assertIn(f'project_ids=[{self.project.id}]', created[0].detail)
        steps = self.audits('onboarding_step', self.project.id)
        self.assertEqual(len(steps), 1)
        self.assertIn('step=4 token', steps[0].detail)
        self.assertIn(token.name, steps[0].detail)

    def test_the_token_covers_the_project_for_scanning_and_the_checklist_turns_done(self):
        from services.api_token_service import resolve_api_token, token_allows_project
        self.login()
        raw = self.raw_of(self.issue())
        token = resolve_api_token(raw)
        self.assertEqual(token.scopes, 'scan')
        self.assertTrue(token_allows_project(token, self.project.id, 'scan'))
        other = self.make_project(self.product)
        self.assertFalse(token_allows_project(token, other.id, 'scan'))
        page = self.client.get(f'/onboarding/{self.project.id}').get_data(as_text=True)
        self.assertIn('data-step="token" data-status="done"', page)

    def test_a_second_submit_with_the_same_name_makes_no_second_token(self):
        self.login()
        self.issue()
        again = self.issue()
        self.assertEqual(again.status_code, 400)
        self.assertIn('already exists', again.get_data(as_text=True))
        self.assertEqual(len(self.tokens_named(f'onb-{self.project.name}')), 1)
        self.assertNotIn('data-token-issued', again.get_data(as_text=True))

    def test_the_suggestion_moves_on_when_the_name_is_taken(self):
        self.login()
        self.issue()
        page = self.client.get(f'/onboarding/{self.project.id}/token').get_data(as_text=True)
        self.assertIn(f'value="onb-{self.project.name}-2"', page)
        self.assertIn('data-token-coverage', page)

    def test_a_bad_name_is_refused_and_writes_nothing(self):
        from models import ApiToken
        self.login()
        before = self.db.session.query(ApiToken).count()
        for name in ('', 'x' * 101, 'bad\nname', 'sec_live_' + 'a' * 30):
            with self.subTest(name):
                self.assertEqual(self.issue(name).status_code, 400)
        self.assertEqual(self.db.session.query(ApiToken).count(), before)

    def test_only_admin_and_sec_admin_make_tokens(self):
        for user_id in ('wiz_owner', 'wiz_dev', 'wiz_viewer'):
            self.login(user_id)
            self.assertEqual(self.issue(self.unique('nope')).status_code, 403, user_id)
        self.login('wiz_secadmin')
        self.assertEqual(self.issue(self.unique('secadm')).status_code, 200)

    def test_a_failed_write_shows_no_exception_text_and_no_token(self):
        from services import onboarding_service
        self.login()
        with mock.patch.object(onboarding_service, 'create_scan_token',
                               side_effect=RuntimeError('boom host=db.internal')):
            response = self.issue()
        self.assertEqual(response.status_code, 500)
        page = response.get_data(as_text=True)
        self.assertNotIn('db.internal', page)
        self.assertNotIn('data-token-issued', page)


class CiStepTestCase(_Part2):

    def make_definitions(self):
        self.login()
        self.post_presets(PRESET_NAMES)

    def test_the_snippet_names_the_environment_the_definitions_and_the_variable_never_a_token(self):
        self.make_definitions()
        self.client.post(f'/onboarding/{self.project.id}/token', data={'token_name': f'onb-{self.project.name}'})
        page = self.client.get(f'/onboarding/{self.project.id}/ci').get_data(as_text=True)
        self.assertIn('data-onboarding-snippet', page)
        self.assertIn(f'SECOPS_ENVIRONMENT_ID: &#39;{self.environment_id}&#39;', page)
        for name in PRESET_NAMES:
            self.assertIn(f'start_scan &#39;{name}&#39;', page)
        self.assertIn('SECOPS_SCAN_TOKEN', page)
        self.assertIn('https://secops.onb.test', page)
        self.assertNotIn('sec_live_', page)

    def test_a_subset_is_taken_from_the_query(self):
        self.make_definitions()
        page = self.client.get(f'/onboarding/{self.project.id}/ci?apply=1&environment_id={self.environment_id}'
                               '&definition=trivy-default').get_data(as_text=True)
        self.assertIn('start_scan &#39;trivy-default&#39;', page)
        self.assertNotIn('start_scan &#39;gitleaks-default&#39;', page)

    def test_an_environment_of_another_project_is_refused_and_the_first_one_is_used(self):
        self.make_definitions()
        self.make_project(self.product, address=f'{HOST}/acme/other')
        foreign = self.last_environment_id
        response = self.client.get(f'/onboarding/{self.project.id}/ci?environment_id={foreign}')
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn('onboarding-error', page)
        self.assertNotIn(f'SECOPS_ENVIRONMENT_ID: &#39;{foreign}&#39;', page)
        self.assertIn(f'SECOPS_ENVIRONMENT_ID: &#39;{self.environment_id}&#39;', page)

    def test_no_definition_says_so_instead_of_an_empty_job(self):
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}/ci').get_data(as_text=True)
        self.assertIn('onboarding-ci-error', page)
        self.assertNotIn('data-onboarding-snippet', page)

    def test_a_definition_bound_to_another_environment_is_not_offered(self):
        from models import User
        from models.native import NativeEnvironment
        from services import scan_definition_service as sds
        self.make_definitions()
        second = NativeEnvironment(name='Second', product_id=self.project.id,
                                   source_code_management_uri=f'{HOST}/acme/second')
        self.db.session.add(second)
        self.db.session.commit()
        sds.create_definition(self.db.session, self.db.session.get(User, 'wiz_admin'), project_id=self.project.id,
                              name='bound-trivy', scanner='Trivy', options={}, environment_id=second.id)
        page = self.client.get(f'/onboarding/{self.project.id}/ci?environment_id={self.environment_id}')
        self.assertNotIn('bound-trivy', page.get_data(as_text=True))
        bound = self.client.get(f'/onboarding/{self.project.id}/ci?environment_id={second.id}')
        self.assertIn('bound-trivy', bound.get_data(as_text=True))

    def test_the_download_is_an_attachment_without_a_token_and_is_audited(self):
        self.make_definitions()
        response = self.client.get(f'/onboarding/{self.project.id}/ci.yml')
        self.assertEqual(response.status_code, 200)
        self.assertIn('attachment', response.headers['Content-Disposition'])
        self.assertIn('secops-platform-scan.gitlab-ci.yml', response.headers['Content-Disposition'])
        body = response.get_data(as_text=True)
        self.assertIn('secops-platform-scan:', body)
        self.assertNotIn('sec_live_', body)
        steps = self.audits('onboarding_step', self.project.id)
        self.assertTrue(any('step=5 ci downloaded' in a.detail for a in steps))

    def test_the_download_without_definitions_is_a_409(self):
        self.login()
        self.assertEqual(self.client.get(f'/onboarding/{self.project.id}/ci.yml').status_code, 409)

    def test_done_writes_the_step_row_and_goes_to_the_result(self):
        self.make_definitions()
        response = self.client.post(f'/onboarding/{self.project.id}/ci',
                                    data={'apply': '1', 'environment_id': str(self.environment_id),
                                          'definition': PRESET_NAMES})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/onboarding/{self.project.id}'))
        steps = [a for a in self.audits('onboarding_step', self.project.id) if 'step=5 ci' in a.detail]
        self.assertEqual(len(steps), 1)
        self.assertIn(f'environment={self.environment_id}', steps[0].detail)

    def test_forbidden_roles_get_403(self):
        self.make_definitions()
        self.login('wiz_owner')
        for url in (f'/onboarding/{self.project.id}/ci', f'/onboarding/{self.project.id}/ci.yml'):
            self.assertEqual(self.client.get(url).status_code, 403, url)
        self.assertEqual(self.client.post(f'/onboarding/{self.project.id}/ci').status_code, 403)


class ResultTestCase(_Part2):

    def test_the_open_button_has_its_own_turkish_and_the_status_keeps_its_own(self):
        """ONB-01-F1: the button is `pgettext('action', 'Open')` = "Aç"; the plain "Open" status stays "Açık"."""
        from babel.messages.pofile import read_po
        catalog_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                    'translations', 'tr', 'LC_MESSAGES', 'messages.po')
        with open(catalog_path, 'rb') as handle:
            catalog = read_po(handle, locale='tr')
        self.assertEqual(catalog.get('Open', context='action').string, 'Aç')
        self.assertEqual(catalog.get('Open').string, 'Açık')
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}').get_data(as_text=True)
        self.assertGreaterEqual(page.count('>Open</a>'), 7)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'templates',
                               'onboarding', 'result.html'), encoding='utf-8') as handle:
            self.assertNotIn("_('Open')", handle.read())

    def test_the_result_links_to_what_was_made_and_the_ci_wizard_deep_link(self):
        self.login()
        page = self.client.get(f'/onboarding/{self.project.id}').get_data(as_text=True)
        for key in ('project', 'definitions', 'tokens', 'run', 'schedules', 'upload_health', 'wizard'):
            self.assertIn(f'data-follow="{key}"', page)
        self.assertIn(f'/project/{self.project.id}"', page)
        self.assertIn(f'/project/{self.project.id}/scan-definitions"', page)
        self.assertIn(f'/operations/uploads?product_id={self.project.id}"', page)
        link = page.split('data-follow="wizard"')[0].rsplit('href="', 1)[1].split('"')[0].replace('&amp;', '&')
        self.assertTrue(link.startswith('/integration?'))
        for expected in ('ci=gitlab', f'product_id={self.product.id}', f'project={self.project.name}',
                         'environment=Development', 'step=2'):
            self.assertIn(expected, link)
        self.assertEqual(self.client.get(link).status_code, 200)

    def test_the_result_is_read_only(self):
        self.login()
        before = len(self.audits('onboarding_step'))
        self.client.get(f'/onboarding/{self.project.id}')
        self.assertEqual(len(self.audits('onboarding_step')), before)

    def test_the_whole_walk_from_a_repository_to_the_result_makes_each_object_once(self):
        path = f"acme/{self.unique('walk')}"
        self.gitlab(detail(7100, path))
        product = self.make_product()
        self.login()
        saved = self.client.post('/onboarding/repository',
                                 data={'product_id': str(product.id), 'repository': path, 'step': 'apply'})
        project_id = int(saved.headers['Location'].rsplit('/', 1)[1])
        base = f'/onboarding/{project_id}'
        # Resume goes to the first missing step, from the data.
        result = self.client.get(base).get_data(as_text=True)
        self.assertIn(f'{base}/definitions', result.split('data-onboarding-continue')[0].rsplit('href="', 1)[1])
        self.assertEqual(self.client.post(f'{base}/definitions', data={'preset': PRESET_NAMES}).status_code, 302)
        name = f'onb-walk-{os.getpid()}-{id(self) % 9973}'
        issued = self.client.post(f'{base}/token', data={'token_name': name})
        self.assertEqual(issued.status_code, 200)
        ci = self.client.get(f'{base}/ci').get_data(as_text=True)
        self.assertIn('data-onboarding-snippet', ci)
        for preset_name in PRESET_NAMES:
            self.assertIn(f'start_scan &#39;{preset_name}&#39;', ci)
        done = self.client.post(f'{base}/ci', data={'apply': '1', 'definition': PRESET_NAMES})
        self.assertEqual(done.status_code, 302)
        final = self.client.get(base).get_data(as_text=True)
        for key in ('product', 'repository', 'definitions', 'token'):
            self.assertIn(f'data-step="{key}" data-status="done"', final)
        self.assertNotIn('data-onboarding-continue', final)
        # A second walk through the same Project doubles nothing.
        self.client.post(f'{base}/definitions', data={'preset': PRESET_NAMES})
        self.assertEqual(self.client.post(f'{base}/token', data={'token_name': name}).status_code, 400)
        from models.manual_scan import ScanDefinition
        self.assertEqual(self.db.session.query(ScanDefinition).filter_by(project_id=project_id).count(), 3)
        self.assertEqual(len(self.tokens_named(name)), 1)
        # Every step left its audit row.
        details = ' | '.join(a.detail for a in self.audits('onboarding_step', project_id))
        for marker in ('step=3 definitions', 'step=4 token', 'step=5 ci'):
            self.assertIn(marker, details)
        self.assertTrue(self.audits('gitlab_discovery_import') or self.audits('scm_discovery_import'))


if __name__ == '__main__':
    unittest.main()
