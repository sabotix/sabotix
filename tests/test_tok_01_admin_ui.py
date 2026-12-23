"""TOK-01 part 1: the API token form chooses the token's projects, and refuses what would not work.

- Unknown scopes (and the retired `admin`) are refused with a message and no token (K5).
- `scan`/`scan_logs` need a project or portfolio; a token with none of all-projects, projects or portfolios is
  refused; a project id that no longer exists is refused.
- The chosen rows and `all_projects` are stored and audited; the list shows them, and warns about a scanning token
  that has no project (one made before migration 174).
- SELECTOR-STD-01 P2: the Products and Projects are `ui.scope_select` in scope mode (no inline script), each Project
  listed once under its own Product; an id the options did not offer is refused (403).
"""
import os
import re
import unittest
from pathlib import Path

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent


class TokenFormTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        from models.native import NativeProduct, NativeProject
        self.db = db
        self.portfolio = NativeProduct(name='contoso')
        db.session.add(self.portfolio)
        db.session.flush()
        self.project = NativeProject(name='contoso-engine', prod_type_id=self.portfolio.id)
        admin = User(id='tok-admin', name='Admin', email='admin@example.com')
        admin.role = 'admin'
        db.session.add_all([self.project, admin])
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'tok-admin'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _create(self, **form):
        data = {'name': form.pop('name', 'ci-token'), **form}
        return self.client.post('/config/api-tokens/create', data=data, follow_redirects=True)

    def _other_product_project(self):
        from models.native import NativeProduct, NativeProject
        product = NativeProduct(name='devops')
        self.db.session.add(product)
        self.db.session.flush()
        project = NativeProject(name='devops-tools', prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def _tokens(self):
        from models import ApiToken
        self.db.session.expire_all()
        return self.db.session.query(ApiToken).all()

    def _flash(self, response):
        return response.get_data(as_text=True)

    def test_an_unknown_scope_is_refused(self):
        for scopes in (['read', 'admin'], ['bogus']):
            with self.subTest(scopes=scopes):
                response = self._create(scopes=scopes, all_projects='1')
                self.assertIn('Unknown token scope', self._flash(response))
        self.assertEqual(self._tokens(), [])

    def test_scanning_needs_a_project(self):
        response = self._create(scopes=['read', 'scan'], all_projects='1')
        self.assertIn('Choose at least one project or product for the scan and scan_logs scopes.',
                      self._flash(response))
        self.assertEqual(self._tokens(), [])

    def test_a_token_must_name_its_projects(self):
        response = self._create(scopes=['read'])
        self.assertIn('Choose projects or products, or allow all projects.', self._flash(response))
        response = self._create(scopes=['read'], project_ids=['999999'])
        self.assertIn('A selected project or product no longer exists', self._flash(response))
        self.assertEqual(self._tokens(), [])

    def test_the_same_id_twice_is_one_choice_and_a_value_that_is_no_id_is_refused(self):
        """Review fix 3: the form compared the found ids with the raw values, so an id sent twice read as deleted."""
        from models import ApiTokenScope
        response = self._create(name='twice', scopes=['read'], project_ids=[str(self.project.id)] * 2,
                                portfolio_ids=[str(self.portfolio.id)] * 2)
        self.assertNotIn('no longer exists', self._flash(response))
        token, = self._tokens()
        rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=token.id).all()
        # TOK-01: the Project belongs to the posted Product, which already covers it: one row.
        self.assertEqual({(r.project_id, r.portfolio_id) for r in rows}, {(None, self.portfolio.id)})
        for name, values in (('letters', ['abc']), ('mixed', [str(self.project.id), 'x']), ('empty', ['']),
                             ('superscript', ['²'])):
            with self.subTest(values=values):
                response = self._create(name=name, scopes=['read'], project_ids=values)
                self.assertIn('A selected project or product no longer exists', self._flash(response))
        self.assertEqual([t.name for t in self._tokens()], ['twice'])

    def test_the_chosen_projects_are_stored_and_audited(self):
        from models import ApiTokenScope, AuditLog
        other_project = self._other_product_project()
        self._create(name='scanner', scopes=['read', 'scan'], project_ids=[str(other_project.id)],
                     portfolio_ids=[str(self.portfolio.id)])
        token, = self._tokens()
        self.assertEqual((token.scopes, token.all_projects), ('read,scan', False))
        rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=token.id).all()
        self.assertEqual({(r.project_id, r.portfolio_id) for r in rows},
                         {(other_project.id, None), (None, self.portfolio.id)})
        audit = self.db.session.query(AuditLog).filter_by(action='create_api_token').one()
        self.assertIn(f'project_ids=[{other_project.id}]', audit.detail)
        self.assertIn(f'portfolio_ids=[{self.portfolio.id}]', audit.detail)

    def test_all_projects_is_stored(self):
        self._create(scopes=['read', 'import'], all_projects='1')
        token, = self._tokens()
        self.assertTrue(token.all_projects)

    def test_the_list_shows_each_tokens_projects_and_warns_about_unscoped_scanning(self):
        from models import ApiToken
        from services.api_token_service import generate_api_token
        generate_api_token('everything', scopes='read', all_projects=True)
        generate_api_token('one', scopes='read', project_ids=[self.project.id])
        old = ApiToken(name='old-scanner', token_hash='o' * 64, token_prefix='sec_live_ol', scopes='scan',
                       all_projects=True)
        self.db.session.add(old)
        self.db.session.commit()
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertIn('All projects', html)
        self.assertIn('contoso-engine', html)
        self.assertEqual(html.count('data-scan-unscoped'), 1)
        self.assertIn('name="project_ids"', html)
        self.assertIn('name="portfolio_ids"', html)
        self.assertIn('name="all_projects"', html)

    def test_a_project_of_a_posted_product_is_not_a_second_row(self):
        """The Projects picker shows a chosen Product's Projects as covered; a posted one is dropped by the server."""
        from models import ApiTokenScope
        other_project = self._other_product_project()
        self._create(name='covered', scopes=['read', 'scan'], portfolio_ids=[str(self.portfolio.id)],
                     project_ids=[str(self.project.id), str(other_project.id)])
        token, = self._tokens()
        rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=token.id).all()
        self.assertEqual({(r.project_id, r.portfolio_id) for r in rows},
                         {(None, self.portfolio.id), (other_project.id, None)})
        # Posting only the Product and its Project creates only the Product row.
        self._create(name='only-product', scopes=['read'], portfolio_ids=[str(self.portfolio.id)],
                     project_ids=[str(self.project.id)])
        token = next(t for t in self._tokens() if t.name == 'only-product')
        rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=token.id).all()
        self.assertEqual([(r.project_id, r.portfolio_id) for r in rows], [(None, self.portfolio.id)])

    # -- SELECTOR-STD-01 P2: the scope list is `ui.scope_select` (scope mode) over options_for(user, 'token') ------------

    def _groups(self, html):
        """The scope list as {product id ('' for a Project with no Product): (Product box ids, Project ids)}, read from
        the rendered page, one entry per `scope-multi-group`."""
        groups = {}
        for chunk in html.split('<div class="scope-multi-group"')[1:]:
            product = re.match(r'\s+data-product="(\d*)"', chunk).group(1)
            end = chunk.find('<div class="scope-multi-none"')
            chunk = chunk if end < 0 else chunk[:end]
            boxes = re.findall(r'name="portfolio_ids" value="(\d+)"', chunk)
            projects = re.findall(r'name="project_ids" value="(\d+)"', chunk)
            self.assertNotIn(product, groups, 'a Product is drawn as two groups')
            groups[product] = (boxes, projects)
        return groups

    def test_the_page_draws_the_scope_list_with_each_project_under_its_own_product(self):
        other_project = self._other_product_project()
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertIn('data-scope-select', html)
        self.assertIn('data-mode="scope"', html)
        groups = self._groups(html)
        self.assertEqual(groups, {
            str(self.portfolio.id): ([str(self.portfolio.id)], [str(self.project.id)]),
            str(other_project.prod_type_id): ([str(other_project.prod_type_id)], [str(other_project.id)]),
        })
        # The old picker's hooks are gone; the "All projects" note stays.
        for gone in ('tokenProjectOthers', 'Projects of other Products', 'data-scope-picker', 'tokenPortfolioPicker'):
            self.assertNotIn(gone, html)
        self.assertIn('id="tokenAllProjectsNote"', html)

    def test_choosing_a_product_covers_only_the_projects_listed_under_it(self):
        """The owner's first report: with Product "devops" chosen, the Projects list still showed contoso Projects. The
        list is grouped by Product, and covering is done per group: the script greys the Projects inside the chosen
        Product's group and touches no other group, so contoso's Project is neither listed under devops nor greyed by it."""
        other_project = self._other_product_project()
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        groups = self._groups(html)
        devops_boxes, devops_projects = groups[str(other_project.prod_type_id)]
        self.assertEqual(devops_boxes, [str(other_project.prod_type_id)])
        self.assertEqual(devops_projects, [str(other_project.id)])
        self.assertNotIn(str(self.project.id), devops_projects)
        self.assertEqual(groups[str(self.portfolio.id)][1], [str(self.project.id)])
        js = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        multi = js[js.index('function initScopeMulti('):js.index('window.initScopeSelect = initScopeSelect;')]
        self.assertIn("const productBox = section.querySelector('[data-scope-product]');", multi)
        self.assertIn("section.querySelectorAll('[data-scope-project]')", multi)
        self.assertNotIn('document.querySelectorAll', multi)             # nothing outside the picker is touched

    def test_every_product_and_project_is_listed_once(self):
        """The owner's second report: a Project was listed twice. Projects of two Products with similar names, a Product with
        two Projects, a Product with none and a Project with no Product: each id is one box, in one place."""
        from models.native import NativeProduct, NativeProject
        other = NativeProduct(name='devops')
        empty = NativeProduct(name='no-projects-yet')
        self.db.session.add_all([other, empty])
        self.db.session.flush()
        self.db.session.add_all([
            NativeProject(name='contoso-api', prod_type_id=self.portfolio.id),
            NativeProject(name='devops-api', prod_type_id=other.id),
            NativeProject(name='devops-ops', prod_type_id=other.id),
            NativeProject(name='orphan-project')])
        self.db.session.commit()
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        project_ids = re.findall(r'name="project_ids" value="(\d+)"', html)
        product_ids = re.findall(r'name="portfolio_ids" value="(\d+)"', html)
        every_project = sorted(str(row.id) for row in self.db.session.query(NativeProject).all())
        every_product = sorted(str(row.id) for row in self.db.session.query(NativeProduct).all())
        self.assertEqual(sorted(project_ids), every_project)
        self.assertEqual(sorted(product_ids), every_product)
        self.assertEqual(len(project_ids), len(set(project_ids)))
        self.assertEqual(len(product_ids), len(set(product_ids)))
        groups = self._groups(html)
        listed = [pid for _boxes, projects in groups.values() for pid in projects]
        self.assertEqual(sorted(listed), every_project)
        self.assertEqual(groups[str(empty.id)], ([str(empty.id)], []))
        orphan_id = self.db.session.query(NativeProject.id).filter_by(name='orphan-project').scalar()
        self.assertEqual(groups[''], ([], [str(orphan_id)]))

    def test_the_form_posts_the_names_the_create_route_reads(self):
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertEqual(html.count('name="project_ids"'), 1)
        self.assertEqual(html.count('name="portfolio_ids"'), 1)
        self.assertNotIn('name="product_type_ids"', html)
        self.assertIn('name="all_projects"', html)

    def test_a_project_without_a_product_is_still_listed(self):
        from models.native import NativeProject
        self.db.session.add(NativeProject(name='orphan-project'))
        self.db.session.commit()
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertIn('data-label="orphan-project"', html)

    def test_a_page_with_nothing_to_choose_says_so_and_still_allows_all_projects(self):
        from models.native import NativeProduct, NativeProject
        self.db.session.query(NativeProject).delete()
        self.db.session.query(NativeProduct).delete()
        self.db.session.commit()
        html = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertIn('No Project is available to you here.', html)
        self.assertNotIn('data-scope-select', html)
        self.assertIn('name="all_projects"', html)

    def test_an_id_the_set_does_not_offer_is_refused_and_no_token_is_made(self):
        """Never dropped: a real id the options do not hold is a 403 from require_offered, for either kind."""
        from unittest.mock import patch
        from services.scope_options_service import ScopeOptions
        offers_nothing = ScopeOptions(action='token', kind='project')
        for field, value in (('project_ids', self.project.id), ('portfolio_ids', self.portfolio.id)):
            with self.subTest(field=field), patch('services.scope_options_service.options_for',
                                                  return_value=offers_nothing):
                response = self.client.post('/config/api-tokens/create',
                                            data={'name': 'refused', 'scopes': ['read'], field: [str(value)]})
                self.assertEqual(response.status_code, 403)
        self.assertEqual(self._tokens(), [])

    def test_the_old_picker_and_its_script_are_gone_and_the_page_has_no_inline_script(self):
        js = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        self.assertNotIn('initTokenScopeFollow', js)
        self.assertNotIn('skipDisabled', js)
        self.assertNotRegex(js, r"\['tokenPortfolio', 'tokenProject'\]")
        page = (ROOT / 'templates/config/api_tokens.html').read_text(encoding='utf-8')
        self.assertNotIn('_api_token_scope_picker', page)
        self.assertNotIn('scope_picker', page)
        self.assertNotRegex(page, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('<script', page)
        self.assertNotIn('onclick', page)

    def test_the_new_token_is_shown_once_in_a_no_store_response_and_never_in_the_session(self):
        from utils.cache_headers import NO_STORE
        response = self.client.post('/config/api-tokens/create', data={'name': 'shown-once', 'scopes': ['read'],
                                                                       'all_projects': '1'})
        self.assertEqual(response.status_code, 200)             # no redirect: nothing carries the value
        text = response.get_data(as_text=True)
        raw = re.search(r'sec_live_[A-Za-z0-9_-]+', text).group(0)
        # Once as text and once as the copy button's data attribute, and never as a flash band on top.
        self.assertEqual(text.count(f'>{raw}</code>'), 1)
        self.assertEqual(text.count(raw), 2)
        self.assertEqual(text.count('alert-success'), 0)
        self.assertEqual(response.headers['Cache-Control'], NO_STORE)
        self.assertNotIn('Location', response.headers)
        with self.client.session_transaction() as sess:
            self.assertNotIn(raw, repr(dict(sess)))
            self.assertEqual(sess.get('_flashes', []), [])
        set_cookie = ' '.join(response.headers.getlist('Set-Cookie'))
        self.assertNotIn(raw, set_cookie)
        # The page that follows does not hold it either.
        page = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertNotIn(raw, page)

    def test_a_refusal_is_flashed_once(self):
        response = self.client.post('/config/api-tokens/create', data={'name': '', 'scopes': ['read']},
                                    follow_redirects=True)
        self.assertEqual(response.get_data(as_text=True).count('Token name is required.'), 1)

    def test_the_pages_that_looped_over_the_flash_no_longer_do(self):
        """base.html renders every flash; a page that loops over get_flashed_messages again shows each one twice."""
        for name in ('config/api_tokens', 'manual_scans/list', 'manual_scans/detail', 'manual_scans/schedules',
                     'manual_scans/run_scan'):
            with self.subTest(name=name):
                source = (ROOT / 'templates' / f'{name}.html').read_text(encoding='utf-8')
                self.assertNotIn('get_flashed_messages', source)
        self.assertIn('get_flashed_messages', (ROOT / 'templates/base.html').read_text(encoding='utf-8'))
