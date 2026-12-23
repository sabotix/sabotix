"""CIGEN-03 part 2: the CI integration wizard's page (routes/integration.py, templates/integration/, the Copy script).

The service layer under it is tested in test_cigen_03_service.py (what `build()` decides, the token writer). This file
tests what a person gets: each step's page, that the code on the page, in the download and from `generate()` is the same
text byte for byte, who may open what, that nothing the person typed or a token's value leaks, and the Turkish page.

Everything runs against the test PostgreSQL (tests/pg_support), one schema per class; no network, no real CI.
"""
import html
import os
import re
import unittest
from pathlib import Path
from urllib.parse import urlencode


from tests import pg_support  # noqa: F401  (the guard that refuses a database that is not the disposable one)

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import ci_generator as gen
from services import ci_recipes, integration_service as svc
from tests.test_cigen_03_service import Seeder, new_app

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = 'https://secops.example.com'
FULL_TOKEN = re.compile(r'sec_live_[0-9a-f]{20,}')
CODE = re.compile(r'<pre id="integrationCode"[^>]*>(.*?)</pre>', re.S)


def code_on(page):
    """The text of the code box as the browser would copy it."""
    match = CODE.search(page)
    return html.unescape(match.group(1)) if match else None


def expected(recipe, identity, target, mode, params=None, **kwargs):
    """What the generator writes for these inputs, called the way `svc.build()` calls it (never block: on by default)."""
    kwargs.setdefault('allow_failure', True)
    return gen.generate(recipe, identity=identity, target=target, mode=mode, params=params, dashboard_url=DASHBOARD,
                        **kwargs)


class WizardCase(unittest.TestCase):
    """One schema, one app and a few users for every test of the class; a test leaves nothing behind but its own tokens
    (the token tests use their own names)."""

    @classmethod
    def setUpClass(cls):
        cls.app = new_app()
        cls.app.config['CACHE'] = None
        cls.app.config['DASHBOARD_URL'] = DASHBOARD
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        cls.db = db
        try:
            cls.seed_data()
        except BaseException:
            db.session.remove()
            cls.ctx.pop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    @classmethod
    def seed_data(cls):
        from datetime import datetime
        from models.native import NativeProjectMember
        s = Seeder(cls.db)
        s.defaults()
        cls.contoso, cls.shop = s.product('contoso'), s.product('shop')
        cls.engine = s.project('contoso-anomaly-engine', cls.contoso)
        cls.web = s.project('shop-web', cls.shop)
        cls.tag = s.environment(cls.engine, 'Tag Release')
        s.environment(cls.engine, 'main')
        cls.web_prod = s.environment(cls.web, 'prod')
        cls.users = {
            'admin': s.user('w-admin', 'admin'), 'sec': s.user('w-sec', 'sec_admin'), 'po': s.user('w-po', 'po'),
            'dev': s.user('w-dev'), 'nobody': s.user('w-nobody'), 'tr': s.user('w-tr', 'po'),
        }
        cls.users['tr'].locale = 'tr'
        for name in ('dev', 'po', 'tr'):            # a grant is what makes a Product visible to a non-admin (K2)
            cls.db.session.add(NativeProjectMember(product_id=cls.engine.id, user_id=cls.users[name].id,
                                                   access_level='developer'))
        trivy = s.tool('Trivy Scan')
        s.upload(cls.tag, trivy, title='Trivy Container Scan', service='engine-svc', when=datetime(2026, 9, 20, 12),
                 build_id='4127')
        # CIGEN-03-F3: an Environment with two streams, and one in a Project only the admins can see.
        cls.lab = s.environment(cls.engine, 'Stream Lab')
        s.upload(cls.lab, trivy, title='Old Scan', service='old-svc', when=datetime(2026, 9, 1, 12))
        s.upload(cls.lab, trivy, title='New Scan', service='new-svc', when=datetime(2026, 9, 25, 12))
        s.upload(cls.web_prod, trivy, title='Shop Scan', service='shop-svc', when=datetime(2026, 9, 10, 12))
        cls.db.session.commit()

    def tearDown(self):
        self.db.session.rollback()

    # -- helpers ----------------------------------------------------------------------------------------------

    def client(self, role=None):
        client = self.app.test_client()
        if role is not None:
            with client.session_transaction() as session:
                session['_user_id'] = self.users[role].id
                session['_fresh'] = True
        return client

    def get(self, role='admin', **query):
        path = '/integration' + (('?' + urlencode(query, doseq=True)) if query else '')
        return self.client(role).get(path)

    def page(self, role='admin', **query):
        response = self.get(role, **query)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:300])
        return response.get_data(as_text=True)

    def ready(self, **overrides):
        """A complete selection for Trivy on GitLab in an Environment that has no stream yet."""
        query = {'ci': 'gitlab', 'scanner': 'Trivy Scan', 'product_id': str(self.contoso.id),
                 'project': 'contoso-anomaly-engine', 'environment': 'main', 'go': '1'}
        query.update(overrides)
        return {k: v for k, v in query.items() if v is not None}

    def identity(self, scanner='Trivy Scan', environment='main', **kwargs):
        values = dict(product_name='contoso', project_name='contoso-anomaly-engine', environment=environment,
                      test_title=scanner, service='anomaly-engine')
        values.update(kwargs)
        return gen.Identity(**values)


# ----------------------------------------------------------------------------------------------------------------

class StepsTest(WizardCase):

    def test_an_anonymous_visitor_is_sent_to_login_and_every_signed_in_role_may_open_it(self):
        response = self.client().get('/integration')
        self.assertEqual(response.status_code, 302)
        self.assertIn('login', response.headers['Location'])
        for role in self.users:
            with self.subTest(role=role):
                self.assertEqual(self.get(role).status_code, 200)

    def test_step_one_offers_the_six_ci_tools_and_marks_the_recommended_one(self):
        page = self.page()
        self.assertIn('data-step="1"', page)
        for key in ('gitlab', 'github', 'azure', 'jenkins', 'shell', 'curl'):
            self.assertIn(f'id="ci-{key}"', page)
        self.assertRegex(page, r'id="ci-gitlab"[^>]*checked')           # the recommended one is preselected
        self.assertNotRegex(page, r'id="ci-github"[^>]*checked')
        self.assertIn('Recommended', page)
        self.assertIn('Not tried in a real CI yet', page)
        self.assertIn('<form method="get" action="/integration"', page)
        self.assertNotIn('<input type="hidden" name="scanner"', page)

    def test_the_step_is_the_first_selection_that_is_missing(self):
        self.assertIn('data-step="2"', self.page(ci='github'))
        self.assertIn('data-step="3"', self.page(ci='github', scanner='Semgrep'))
        self.assertIn('data-step="1"', self.page(ci='circleci'))                       # not a CI tool of ours
        self.assertIn('data-step="2"', self.page(ci='github', scanner='Not A Scanner'))
        self.assertIn('data-step="4"', self.page(**self.ready()))

    def test_step_two_lists_every_scanner_with_what_it_does_and_the_filter_box(self):
        page = self.page(ci='gitlab')
        self.assertIn('id="scannerFilter"', page)
        for name in list(ci_recipes.RECIPES) + ['SARIF']:
            self.assertIn(f'value="{name}"', page, name)
        self.assertIn('Runs the scanner', page)
        self.assertIn('Upload only', page)
        self.assertIn('Closes findings', page)
        self.assertRegex(page, r'<input type="hidden" name="ci" value="gitlab">')
        self.assertIn('<input type="hidden" name="step" value="3">', page)

    def test_the_curl_target_says_it_only_uploads_whatever_the_scanner(self):
        page = self.page(ci='curl')
        self.assertIn('only uploads a report you already have, so no scanner is run', page)

    def test_a_scanner_chosen_earlier_is_marked_when_the_person_goes_back_to_step_two(self):
        page = self.page(**self.ready(step='2'))
        self.assertIn('data-step="2"', page)
        self.assertRegex(page, r'value="Trivy Scan"[^>]*checked')
        self.assertIn('Dependencies and images', page)                               # the facts card of the scanner
        self.assertIn('trivy.json', page)

    def test_a_step_that_was_not_reached_cannot_be_asked_for(self):
        self.assertIn('data-step="1"', self.page(step='4'))
        self.assertIn('data-step="2"', self.page(ci='gitlab', step='4'))

    def test_step_three_has_the_fields_of_the_scanner_and_only_that_scanners(self):
        page = self.page(ci='gitlab', scanner='Trivy Scan')
        for field in ('id="product"', 'id="project"', 'id="environment"', 'id="test_title"', 'id="service"',
                      'name="severity"', 'name="noreact"', 'name="report"'):
            self.assertIn(field, page)
        for token in ('vuln', 'secret', 'license', 'misconfig'):
            self.assertIn(f'id="scope-{token}"', page)
        self.assertIn('name="scope" value=""', page)                                  # "none ticked" is told from "not sent"
        self.assertIn('<input type="hidden" name="go" value="1">', page)
        other = self.page(ci='gitlab', scanner='Semgrep')
        self.assertNotIn('id="scope-vuln"', other)
        self.assertIn('id="param-rules"', other)
        zap = self.page(ci='gitlab', scanner='ZAP Scan')
        self.assertRegex(zap, r'id="param-url"[^>]*required')                           # a URL with no default is required

    def test_the_product_list_is_the_users_own_and_a_user_with_none_is_told_so(self):
        admin = self.page('admin', ci='gitlab', scanner='Trivy Scan')
        self.assertIn('>contoso</option>', admin)
        self.assertIn('>shop</option>', admin)
        dev = self.page('dev', ci='gitlab', scanner='Trivy Scan')
        self.assertIn('>contoso</option>', dev)
        self.assertNotIn('>shop</option>', dev)
        self.assertNotIn('You can see no Product yet', dev)
        nobody = self.page('nobody', ci='gitlab', scanner='Trivy Scan')
        self.assertNotIn('>contoso</option>', nobody)
        self.assertIn('You can see no Product yet', nobody)

    def test_the_deep_link_opens_step_three_filled_from_the_project(self):
        page = self.page(ci='gitlab', scanner='Trivy Scan', project_id=str(self.engine.id), mode='upload')
        self.assertIn('data-step="3"', page)
        self.assertIn('value="contoso-anomaly-engine"', page)
        self.assertRegex(page, rf'<option value="{self.contoso.id}" selected>contoso</option>')
        self.assertRegex(page, r'id="mode-upload"[^>]*checked')
        self.assertNotIn('Environment is required', page)                             # a link must not scold

    def test_a_submitted_form_shows_what_is_missing(self):
        page = self.page(ci='gitlab', scanner='Trivy Scan', go='1', product_id=str(self.contoso.id))
        self.assertIn('data-step="3"', page)
        self.assertIn('Project is required.', page)
        self.assertIn('id="err-project"', page)

    def test_an_empty_trivy_scanner_list_is_refused_with_the_pages_own_words(self):
        page = self.page(**self.ready(scope=''))
        self.assertIn('data-step="3"', page)
        self.assertIn('Choose at least one of', page)

    def test_only_the_wizards_own_keys_are_carried_between_steps(self):
        query = urlencode({'ci': 'gitlab', 'evil"><x': '1', 'ci2': 'z', 'project': 'a"b'})
        page = self.client('admin').get(f'/integration?{query}').get_data(as_text=True)
        fields = re.findall(r'<input type="hidden" name="([^"]*)"', page)
        self.assertIn('ci', fields)
        self.assertEqual([f for f in fields if f not in ('csrf_token', 'next', 'ci', 'step', 'project', 'go')], [])
        self.assertNotIn('evil"', page.replace('&#34;', '"'))
        self.assertRegex(self.page(ci='gitlab', scanner='Trivy Scan', project='a"b'),
                         r'id="project"[^>]*value="a&#34;b"')


class ReviewStreamsTest(WizardCase):

    def selection(self, **extra):
        return self.ready(environment='Tag Release', **extra)

    def test_an_environment_with_streams_shows_them_once_before_the_code(self):
        page = self.page(**self.selection())
        self.assertIn('data-step="3"', page)
        self.assertIn('Check which one the pipeline continues', page)
        self.assertRegex(page, r'name="stream" id="stream-1" value="0"[^>]*checked')
        self.assertIn('data-stream-title="Trivy Container Scan"', page)
        self.assertIn('data-stream-service="engine-svc"', page)
        self.assertIn('Last upload 2026-09-20', page)
        self.assertIn('Generate the pipeline', page)
        self.assertIn(f'<input type="hidden" name="streams_seen" value="{self.tag.id}">', page)
        self.assertRegex(page, r'<details data-stream-advanced hidden')       # the stream's own names are not asked again

    def test_having_seen_them_the_person_gets_the_code_for_the_stream_they_chose(self):
        page = self.page(**self.selection(streams_seen=str(self.tag.id)))
        self.assertIn('data-step="4"', page)
        text = code_on(page)
        self.assertIn("test_title=Trivy Container Scan'", text)
        self.assertIn("service=engine-svc'", text)

    def test_the_streams_seen_mark_is_for_one_environment_only(self):
        page = self.page(**self.selection(streams_seen=str(self.tag.id + 999)))
        self.assertIn('data-step="3"', page)
        self.assertIn('Check which one the pipeline continues', page)

    def test_a_new_stream_is_one_the_person_names_themselves(self):
        page = self.page(**self.selection(streams_seen=str(self.tag.id), test_title='My Own Scan', service='mine'))
        self.assertIn('data-step="4"', page)
        text = code_on(page)
        self.assertIn("test_title=My Own Scan'", text)
        self.assertIn("service=mine'", text)
        self.assertNotIn('Trivy Container Scan', text)


class StreamPickerTest(WizardCase):
    """CIGEN-03-F3: the Environment's streams are listed as soon as the selection names one, the newest checked, and
    the title and service are asked only for a new stream."""

    def lab_query(self, **extra):
        """The selection of the two-stream Environment on step 3, as the Change link (or the script's own first render)
        shows it: `step=3`, because a whole selection otherwise goes to the code (`go` only when asked for)."""
        extra.setdefault('step', '3')
        return self.ready(environment='Stream Lab', go=extra.pop('go', None), **extra)

    def streams_json(self, role='admin', **query):
        response = self.client(role).get('/integration/streams?' + urlencode(query))
        return response, (response.get_json(silent=True) or {})

    def selection(self, **extra):
        query = {'scanner': 'Trivy Scan', 'product_id': str(self.contoso.id), 'project': 'contoso-anomaly-engine',
                 'environment': 'Stream Lab'}
        query.update(extra)
        return query

    def test_the_streams_are_listed_on_the_first_render_newest_first_with_a_new_stream_last(self):
        page = self.page(**self.lab_query())
        self.assertIn('data-step="3"', page)
        self.assertNotIn('Check which one the pipeline continues', page)       # nothing has to be pressed first
        self.assertRegex(page, r'name="stream" id="stream-1" value="0" data-stream-title="New Scan" '
                               r'data-stream-service="new-svc" checked')
        self.assertRegex(page, r'name="stream" id="stream-2" value="1" data-stream-title="Old Scan" '
                               r'data-stream-service="old-svc" >')
        self.assertLess(page.index('id="stream-1"'), page.index('id="stream-2"'))
        self.assertLess(page.index('id="stream-2"'), page.index('id="stream-new"'))
        self.assertNotRegex(page, r'id="stream-new"[^>]*checked')
        self.assertIn(f'<input type="hidden" name="streams_seen" value="{self.lab.id}">', page)
        self.assertIn('Last upload 2026-09-25', page)

    def test_a_continued_stream_hides_title_and_service_and_the_form_still_carries_its_values(self):
        page = self.page(**self.lab_query())
        self.assertRegex(page, r'<details data-stream-advanced hidden')
        self.assertRegex(page, r'<input id="test_title"[^>]*value="New Scan"')
        self.assertRegex(page, r'<input id="service"[^>]*value="new-svc"')

    def test_the_form_the_list_prepared_goes_straight_to_the_code_of_the_checked_stream(self):
        # What the form sends after the person saw the list: the checked stream's names and the mark.
        page = self.page(**self.lab_query(test_title='Old Scan', service='old-svc', streams_seen=str(self.lab.id), go='1',
                                                step=None))
        self.assertIn('data-step="4"', page)
        text = code_on(page)
        self.assertIn("test_title=Old Scan'", text)
        self.assertIn("service=old-svc'", text)
        newest = self.page(**self.lab_query(streams_seen=str(self.lab.id), go='1', step=None))
        self.assertIn("test_title=New Scan'", code_on(newest))
        self.assertIn("service=new-svc'", code_on(newest))

    def test_a_new_stream_shows_title_and_service_under_advanced_with_the_defaults_and_says_what_service_is(self):
        fresh = self.page(**self.ready(environment='Brand New Environment', go=None, step='3'))
        self.assertRegex(fresh, r'<details data-stream-advanced\s+>')            # not hidden: there is no stream to continue
        self.assertRegex(fresh, r'<input id="test_title"[^>]*value="Trivy Scan"')
        self.assertRegex(fresh, r'<input id="service"[^>]*value="anomaly-engine"')
        self.assertIn('two services of a monorepo. Most pipelines leave both as they are', fresh)
        self.assertIn('data-default-service="anomaly-engine"', fresh)
        chosen = self.page(**self.lab_query(test_title='Own Scan', service='own-svc'))
        self.assertRegex(chosen, r'id="stream-new"[^>]*checked')
        self.assertNotRegex(chosen, r'id="stream-1"[^>]*checked')
        self.assertNotIn('<details data-stream-advanced hidden', chosen)
        self.assertRegex(chosen, r'<details data-stream-advanced\s+open>')       # the person's own names stay in view
        self.assertIn('A new stream never closes the old stream', chosen)

    def test_a_project_the_user_may_not_see_lists_nothing_and_reads_like_one_that_does_not_exist(self):
        hidden = dict(ci='gitlab', scanner='Trivy Scan', product_id=str(self.shop.id), project='shop-web',
                      environment='prod')
        admin = self.page('admin', **hidden)
        self.assertIn('id="stream-1"', admin)
        self.assertIn('data-stream-title="Shop Scan"', admin)
        dev = self.client('dev').get('/integration?' + urlencode(hidden)).get_data(as_text=True)
        self.assertNotIn('Shop Scan', dev)
        self.assertNotIn('shop-svc', dev)
        self.assertNotIn('id="stream-1"', dev)
        self.assertIn('Pick a Project and an Environment that already exist', dev)

    def test_a_scanner_that_is_read_from_the_file_lists_no_streams(self):
        page = self.page(**self.lab_query(scanner='SARIF'))
        self.assertNotIn('id="stream-1"', page)
        self.assertNotIn('id="stream-new"', page)
        self.assertIn('A SARIF upload takes its scanner from the file', page)

    def test_an_environment_without_a_stream_for_the_scanner_says_the_first_upload_starts_one(self):
        page = self.page(**self.ready(environment='main', go=None, step='3'))
        self.assertNotIn('id="stream-1"', page)
        self.assertIn('has no stream for Trivy Scan yet', page)

    def test_the_endpoint_needs_a_login(self):
        response = self.client().get('/integration/streams?' + urlencode(self.selection()))
        self.assertEqual(response.status_code, 302)
        self.assertIn('login', response.headers['Location'])

    def test_the_endpoint_answers_with_the_streams_the_newest_checked_and_the_defaults(self):
        response, data = self.streams_json(**self.selection())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertEqual((data['count'], data['environment_id']), (2, self.lab.id))
        self.assertEqual((data['default_title'], data['default_service']), ('Trivy Scan', 'anomaly-engine'))
        self.assertRegex(data['html'], r'name="stream" id="stream-1" value="0" data-stream-title="New Scan" '
                                       r'data-stream-service="new-svc" checked')
        self.assertNotRegex(data['html'], r'id="stream-new"[^>]*checked')
        self.assertLess(data['html'].index('id="stream-2"'), data['html'].index('id="stream-new"'))

    def checked_values(self, html_text):
        """The `value` of the radio that carries `checked` ('new' for the new-stream radio), None when none does."""
        for tag in re.findall(r'<input[^>]*name="stream"[^>]*>', html_text):
            if re.search(r'\schecked\b', tag):
                return re.search(r'value="([^"]*)"', tag).group(1)
        return None

    def test_the_endpoint_checks_the_stream_the_typed_names_continue(self):
        # F-07: the older stream, typed under Advanced, stays the checked one when the list is read again.
        _response, data = self.streams_json(**self.selection(test_title='Old Scan', service='old-svc'))
        self.assertEqual(self.checked_values(data['html']), '1')
        self.assertRegex(data['html'], r'id="stream-2" value="1" data-stream-title="Old Scan" '
                                       r'data-stream-service="old-svc" checked')
        self.assertNotRegex(data['html'], r'id="stream-new"[^>]*checked')

    def test_the_endpoint_checks_a_new_stream_when_the_typed_names_match_none(self):
        for typed in ({'test_title': 'Own Scan', 'service': 'own-svc'}, {'test_title': 'Old Scan', 'service': 'new-svc'},
                      {'test_title': 'Own Scan'}):
            with self.subTest(typed=typed):
                _response, data = self.streams_json(**self.selection(**typed))
                self.assertEqual(data['count'], 2)
                self.assertEqual(self.checked_values(data['html']), 'new')

    def test_the_endpoint_checks_the_newest_stream_when_nothing_was_typed(self):
        for typed in ({}, {'test_title': '', 'service': ''}, {'test_title': '  ', 'service': ' '}):
            with self.subTest(typed=typed):
                _response, data = self.streams_json(**self.selection(**typed))
                self.assertEqual(self.checked_values(data['html']), '0')

    def test_the_page_and_the_endpoint_check_the_same_radio_for_the_same_query(self):
        for typed in ({}, {'test_title': 'Old Scan', 'service': 'old-svc'}, {'test_title': 'New Scan', 'service': 'new-svc'},
                      {'test_title': 'Own Scan', 'service': 'own-svc'}, {'test_title': 'Old Scan'}, {'service': 'old-svc'}):
            with self.subTest(typed=typed):
                page = self.page(**self.lab_query(**typed))
                _response, data = self.streams_json(**self.selection(**typed))
                self.assertIsNotNone(self.checked_values(page))
                self.assertEqual(self.checked_values(page), self.checked_values(data['html']))

    def test_the_stream_box_sends_the_typed_names_and_never_overwrites_them(self):
        script = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        start = script.index('function initIntegrationWizard')
        wizard = script[start:script.index('window.initIntegrationWizard', start)]
        for needle in ("query.set('test_title'", "query.set('service'", 'edited', "addEventListener('input', typed)"):
            self.assertIn(needle, wizard)
        # Typed names are guarded before a stream's values are written, and a list that no longer reflects the
        # selection neither replaces the list nor sets streams_seen.
        self.assertIn('if (existing && (userChoice || !edited))', wizard)
        self.assertIn('if (!edited) [title.value, service.value] = defaults();', wizard)
        self.assertIn('params().toString() !== key', wizard)
        self.assertLess(wizard.index('params().toString() !== key'), wizard.index('seen.value ='))

    def test_the_endpoint_refuses_other_peoples_projects_by_listing_nothing(self):
        hidden = self.selection(product_id=str(self.shop.id), project='shop-web', environment='prod')
        _response, admin = self.streams_json('admin', **hidden)
        self.assertEqual(admin['count'], 1)
        response, dev = self.streams_json('dev', **hidden)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(dev['count'], 0)
        self.assertIsNone(dev['environment_id'])
        self.assertNotIn('Shop Scan', dev['html'])
        self.assertNotIn('shop-svc', dev['html'])
        _response, missing = self.streams_json('dev', **self.selection(product_id=str(self.shop.id),
                                                                       project='shop-nothing', environment='prod'))
        self.assertEqual(dev['html'], missing['html'])                          # visible and absent read the same
        _response, nobody = self.streams_json('nobody', **self.selection())
        self.assertEqual((nobody['count'], nobody['environment_id']), (0, None))

    def test_the_endpoint_lists_nothing_for_a_project_in_another_product_sarif_or_a_new_name(self):
        for label, query in (('other product', self.selection(product_id=str(self.shop.id))),
                             ('sarif', self.selection(scanner='SARIF')),
                             ('new environment', self.selection(environment='Nowhere')),
                             ('no names', {'scanner': 'Trivy Scan'})):
            with self.subTest(label):
                response, data = self.streams_json(**query)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(data['count'], 0)
                self.assertNotIn('id="stream-1"', data['html'])
        sarif = self.streams_json(**self.selection(scanner='SARIF'))[1]
        self.assertIn('A SARIF upload takes its scanner from the file', sarif['html'])

    def test_the_endpoint_refuses_a_scanner_the_wizard_does_not_offer(self):
        for query in ({}, {'scanner': 'Not A Scanner'}):
            with self.subTest(query=query):
                response, _data = self.streams_json(**query)
                self.assertEqual(response.status_code, 400)

    def test_the_stream_box_is_wired_by_the_script_with_no_inline_handler(self):
        script = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        for hook in ('data-stream-list', 'data-stream-advanced', 'streamsUrl', 'streams_seen'):
            self.assertIn(hook, script)
        page = self.page(**self.lab_query())
        self.assertIn('data-streams-url="/integration/streams"', page)
        self.assertIn('data-scanner="Trivy Scan"', page)


class CodeTest(WizardCase):
    """Step 4: the code on the page, the download and the generator are one text."""

    def combos(self):
        trivy, semgrep = ci_recipes.RECIPES['Trivy Scan'], ci_recipes.RECIPES['Semgrep']
        return [
            ('gitlab', trivy, {'scope': ['vuln', 'secret'], 'target': '.'}, {'scope': 'vuln,secret', 'target': '.'}),
            ('github', semgrep, {'rules': 'p/default', 'target': '.'}, {'rules': 'p/default', 'target': '.'}),
            ('azure', trivy, {'scope': ['vuln'], 'target': 'src'}, {'scope': 'vuln', 'target': 'src'}),
            ('jenkins', semgrep, {'rules': 'p/owasp-top-ten', 'target': '.'},
             {'rules': 'p/owasp-top-ten', 'target': '.'}),
            ('shell', trivy, {'scope': ['vuln', 'misconfig'], 'target': '.'},
             {'scope': 'vuln,misconfig', 'target': '.'}),
        ]

    def test_the_page_and_the_download_equal_the_generators_text_for_five_ci_tools_and_two_scanners(self):
        for ci, recipe, form_params, gen_params in self.combos():
            with self.subTest(ci=ci, scanner=recipe.scanner):
                query = self.ready(ci=ci, scanner=recipe.scanner, **form_params)
                want = expected(recipe, self.identity(recipe.scanner), ci, ci_recipes.FULL, gen_params)
                page = self.page(**query)
                self.assertIn('data-step="4"', page)
                self.assertEqual(code_on(page), want.text)
                self.assertIn(f'<span class="m" style="font-size: 12px;" lang="en">{html.escape(want.filename)}</span>',
                              page)
                response = self.client('admin').get('/integration/download?' + urlencode(query, doseq=True))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_data(), want.text.encode('utf-8'))
                self.assertEqual(response.headers['Content-Type'], 'text/plain; charset=utf-8')
                self.assertEqual(response.headers['Content-Disposition'], f'attachment; filename="{want.filename}"')
                self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
                self.assertIn(f'href="/integration/download?', page)

    def test_the_curl_target_is_pinned_to_upload_and_the_page_says_why(self):
        page = self.page(**self.ready(ci='curl', mode='full'))
        want = expected(ci_recipes.RECIPES['Trivy Scan'], self.identity(), 'curl', ci_recipes.UPLOAD,
                        {'scope': 'vuln,secret', 'target': '.'})
        self.assertEqual(code_on(page), want.text)
        self.assertNotIn('docker run', code_on(page))
        self.assertIn('The curl target only uploads a report you already have, so the scanner is not run.', page)

    def test_an_upload_only_scanner_gets_upload_mode_whatever_the_link_asks(self):
        page = self.page(**self.ready(scanner='Fortify Scan', mode='full'))
        want = expected(ci_recipes.RECIPES['Fortify Scan'], self.identity('Fortify Scan'), 'gitlab',
                        ci_recipes.UPLOAD)
        self.assertEqual(code_on(page), want.text)
        self.assertIn('cannot be run by a pipeline', page)

    def test_the_download_of_an_unfinished_selection_goes_back_to_the_wizard(self):
        response = self.client('admin').get('/integration/download?ci=gitlab&scanner=Trivy%20Scan')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].startswith('/integration?'))
        self.assertIn('ci=gitlab', response.headers['Location'])
        self.assertEqual(self.client().get('/integration/download').status_code, 302)

    def test_what_the_person_typed_is_escaped_on_the_page_and_exact_in_the_file(self):
        nasty = "x'$(id)<b>${{ github.token }}&amp;"
        for ci in ('github', 'gitlab'):
            with self.subTest(ci=ci):
                query = self.ready(ci=ci, project=nasty, test_title='Trivy Scan', service='svc')
                page = self.page(**query)
                want = expected(ci_recipes.RECIPES['Trivy Scan'], self.identity(project_name=nasty, service='svc'), ci,
                                ci_recipes.FULL, {'scope': 'vuln,secret', 'target': '.'})
                self.assertEqual(code_on(page), want.text)
                self.assertNotIn('<b>${{', page)
                self.assertIn('&lt;b&gt;', page)
                body = self.client('admin').get('/integration/download?' + urlencode(query)).get_data()
                self.assertEqual(body, want.text.encode('utf-8'))
                response = self.client('admin').get('/integration/download?' + urlencode(query))
                self.assertNotIn(nasty, response.headers['Content-Disposition'])

    def test_a_scanner_that_never_closes_shows_the_generators_warning_and_keeps_close_off(self):
        never = next(r for r in ci_recipes.RECIPES.values() if ci_recipes.closes(r) == 'never'
                     and ci_recipes.FULL in r.modes and not any(p.default is None for p in r.params))
        query = self.ready(scanner=never.scanner, close='1', **{p.name: p.default for p in never.params})
        page = self.page(**query)
        self.assertIn('data-step="4"', page)
        self.assertIn('data-generator-warnings', page)
        self.assertIn('never closes findings', page)
        self.assertIn('Does not close old findings', page)
        form = self.page(ci='gitlab', scanner=never.scanner)
        self.assertRegex(form, r'name="close" id="close" value="1"\s*disabled')
        self.assertIn('never closes findings, so this stays off', form)

    def test_a_scanner_that_closes_starts_with_the_switch_on_and_the_person_can_turn_it_off(self):
        form = self.page(ci='gitlab', scanner='Trivy Scan')
        self.assertRegex(form, r'name="close" id="close" value="1"\s*checked')
        page = self.page(**self.ready(close='0'))
        self.assertIn('Does not close old findings', page)
        self.assertIn('close_old_findings=false', code_on(page))
        self.assertRegex(self.page(**self.ready(close='1')), r'Closes old findings')

    def test_never_block_is_on_by_default_and_the_person_can_turn_it_off(self):
        """K7: the switch is checked until the person turns it off; the code and the chip follow it."""
        form = self.page(ci='gitlab', scanner='Trivy Scan')
        self.assertRegex(form, r'name="noblock" id="noblock" value="1"\s*checked')
        on = self.page(**self.ready())
        self.assertIn('Never blocks the pipeline', on)
        self.assertEqual(code_on(on).count('allow_failure: true'), 2)
        off = self.page(**self.ready(noblock='0'))
        self.assertIn('A failure stops the pipeline', off)
        self.assertNotIn('allow_failure', code_on(off))
        self.assertNotRegex(self.page(ci='gitlab', scanner='Trivy Scan', noblock='0'),
                            r'id="noblock" value="1"\s*checked')
        for ci, needle in (('github', 'continue-on-error: true'), ('azure', 'continueOnError: true'),
                           ('jenkins', 'catchError('), ('bitbucket', 'trap ')):
            with self.subTest(ci):
                self.assertIn(needle, code_on(self.page(**self.ready(ci=ci))))
                self.assertNotIn(needle, code_on(self.page(**self.ready(ci=ci, noblock='0'))))

    def test_the_curl_target_has_no_never_block_switch(self):
        self.assertNotIn('id="noblock"', self.page(ci='curl', scanner='Trivy Scan'))

    def test_the_chips_say_what_was_chosen(self):
        page = self.page(**self.ready(severity='High'))
        self.assertIn('data-selection-chips', page)
        for text in ('GitLab CI', 'Trivy Scan', 'contoso › contoso-anomaly-engine › main',
                     'Stream: Trivy Scan / anomaly-engine', 'scope: vuln,secret', 'Minimum severity: High'):
            self.assertIn(text, page)

    def test_step_four_without_a_usable_dashboard_url_says_so_and_offers_no_code(self):
        self.app.config['DASHBOARD_URL'] = 'ftp://nope'
        try:
            page = self.page(**self.ready())
        finally:
            self.app.config['DASHBOARD_URL'] = DASHBOARD
        self.assertIn('data-step="4"', page)
        self.assertIn('not a plain http(s) address', page)
        self.assertIsNone(code_on(page))

    def test_an_unset_dashboard_url_is_a_warning_for_everyone_and_the_link_is_the_admins(self):
        self.app.config['DASHBOARD_URL'] = ''
        try:
            admin, po = self.page('admin', **self.ready()), self.page('po', **self.ready())
        finally:
            self.app.config['DASHBOARD_URL'] = DASHBOARD
        for page in (admin, po):
            self.assertIn('data-dashboard-warning', page)
            self.assertIn('http://localhost:5001', page)
        self.assertIn('/config/settings/application', admin)
        self.assertNotIn('/config/settings/application', po)
        self.assertNotIn('data-dashboard-warning', self.page('admin', **self.ready()))


class TokenTest(WizardCase):

    def test_step_four_shows_the_secrets_name_and_place_and_never_a_token(self):
        for role in self.users:
            with self.subTest(role=role):
                page = self.page(role, **self.ready()) if role != 'nobody' else self.page('admin', **self.ready())
                self.assertIn('SECOPS_API_TOKEN', page)
                self.assertIn('A masked, protected CI/CD variable', page)
                self.assertNotRegex(page, FULL_TOKEN)

    def test_an_admin_sees_the_covering_tokens_and_the_create_form_others_are_told_to_ask(self):
        from services.api_token_service import generate_api_token
        generate_api_token(name='covers-contoso', scopes='import', created_by_email='x@example.com',
                           all_projects=False, project_ids=(), portfolio_ids=(self.contoso.id,))
        generate_api_token(name='covers-shop', scopes='import', created_by_email='x@example.com',
                           all_projects=False, project_ids=(), portfolio_ids=(self.shop.id,))
        for role in ('admin', 'sec'):
            page = self.page(role, **self.ready())
            self.assertIn('data-token-coverage', page)
            self.assertIn('covers-contoso', page)
            self.assertNotIn('covers-shop', page)
            self.assertIn('data-token-form', page)
            self.assertIn('action="/integration/token"', page)
            self.assertNotRegex(page, FULL_TOKEN)
        for role in ('po', 'dev'):
            page = self.page(role, **self.ready()) if role == 'po' else self.page(
                role, **self.ready(environment='main'))
            self.assertIn('data-token-ask', page)
            self.assertNotIn('data-token-form', page)
            self.assertNotIn('covers-contoso', page)
            self.assertIn('Ask an administrator or a security administrator', page)

    def create(self, role='admin', name='gitlab-contoso-wizard', **query):
        form = dict(self.ready(**query), token_name=name)
        client = self.client(role)
        return client, client.post('/integration/token', data=form)

    def test_an_admin_makes_the_token_here_and_sees_its_value_once_in_that_one_response(self):
        from models import ApiToken, ApiTokenScope, AuditLog
        from services.api_token_service import hash_token
        client, response = self.create()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        page = response.get_data(as_text=True)
        raw = FULL_TOKEN.findall(page)
        self.assertEqual(len(set(raw)), 1)
        raw = raw[0]
        self.assertRegex(raw, r'^sec_live_[0-9a-f]{40}$')
        self.assertIn('data-token-issued', page)
        self.assertIn('shown only once', page)
        self.assertNotIn(raw, code_on(page))                                           # not in the code
        self.assertNotIn(raw, response.headers.get('Location', ''))
        self.db.session.expire_all()
        row = self.db.session.query(ApiToken).filter_by(name='gitlab-contoso-wizard').one()
        self.assertEqual((row.scopes, row.all_projects, row.token_hash), ('import', False, hash_token(raw)))
        # K8: the Project exists, so the row is the Project's and the page says so.
        self.assertEqual([(r.project_id, r.portfolio_id) for r in self.db.session.query(ApiTokenScope)
                          .filter_by(api_token_id=row.id)], [(self.engine.id, None)])
        self.assertIn('It covers the Project contoso-anomaly-engine only', page)
        audit = self.db.session.query(AuditLog).filter_by(action='create_api_token', target_id=str(row.id)).one()
        self.assertNotIn(raw, audit.detail or '')
        # Not again: the code page, the download, the token list and the session never carry it.
        again = client.get('/integration?' + urlencode(self.ready())).get_data(as_text=True)
        self.assertNotRegex(again, FULL_TOKEN)
        self.assertIn('gitlab-contoso-wizard', again)                                  # listed by name, as covering
        self.assertNotRegex(client.get('/config/api-tokens').get_data(as_text=True), FULL_TOKEN)
        self.assertNotIn(raw, str(dict(self.session_of(client))))

    def session_of(self, client):
        with client.session_transaction() as session:
            return dict(session)

    def test_the_audit_text_is_the_one_the_api_tokens_page_writes(self):
        from models import AuditLog
        from services.api_token_service import creation_audit_detail
        self.create(name='audit-by-wizard', project='a-project-nobody-opened-yet')     # no Project: the Product row
        client = self.client('admin')
        client.post('/config/api-tokens/create', data={'name': 'audit-by-page', 'scopes': ['import'],
                                                       'portfolio_ids': [str(self.contoso.id)]})
        self.db.session.expire_all()
        rows = {r.target_id: r for r in self.db.session.query(AuditLog).filter_by(action='create_api_token')}
        from models import ApiToken
        ids = {t.name: str(t.id) for t in self.db.session.query(ApiToken).filter(
            ApiToken.name.in_(['audit-by-wizard', 'audit-by-page']))}
        wizard, page = rows[ids['audit-by-wizard']], rows[ids['audit-by-page']]
        self.assertEqual(wizard.detail.replace('audit-by-wizard', 'NAME'), page.detail.replace('audit-by-page', 'NAME'))
        self.assertEqual(wizard.detail, creation_audit_detail('audit-by-wizard', 'import', all_projects=False,
                                                              project_ids=(), portfolio_ids=(self.contoso.id,)))

    def test_the_token_is_for_the_project_when_it_exists_and_for_the_product_when_it_does_not(self):
        """K8: the narrowest row that works, and the page says which, before the token is made and after."""
        from models import ApiToken, ApiTokenScope, AuditLog
        from services.api_token_service import creation_audit_detail
        existing = self.page(**self.ready())
        self.assertRegex(existing, r'data-token-scope-note>\s*Creates a token with the import scope for the Project '
                                   r'contoso-anomaly-engine only')
        fresh = self.page(**self.ready(project='brand-new-project'))
        self.assertRegex(fresh, r'data-token-scope-note>\s*This project does not exist yet, so the token is made for '
                                r'the Product contoso')
        client, response = self.create(name='k8-new-project', project='brand-new-project')
        self.assertEqual(response.status_code, 200)
        self.assertIn('It covers every project of the Product contoso', response.get_data(as_text=True))
        self.db.session.expire_all()
        row = self.db.session.query(ApiToken).filter_by(name='k8-new-project').one()
        self.assertEqual(row.scopes, 'import')
        self.assertEqual([(r.project_id, r.portfolio_id) for r in self.db.session.query(ApiTokenScope)
                          .filter_by(api_token_id=row.id)], [(None, self.contoso.id)])
        client, response = self.create(name='k8-existing')
        self.assertEqual(response.status_code, 200)
        self.db.session.expire_all()
        row = self.db.session.query(ApiToken).filter_by(name='k8-existing').one()
        self.assertEqual(row.scopes, 'import')
        audit = self.db.session.query(AuditLog).filter_by(action='create_api_token', target_id=str(row.id)).one()
        self.assertEqual(audit.detail, creation_audit_detail('k8-existing', 'import', all_projects=False,
                                                             project_ids=(self.engine.id,), portfolio_ids=()))

    def test_a_project_of_another_product_or_one_that_is_gone_makes_no_token(self):
        """K8: the Project row is only for a Project of the chosen Product; anything else is refused before a write."""
        from models import ApiToken
        from utils.errors import AdminInputError
        before = self.db.session.query(ApiToken).count()
        for project_id in (self.web.id, 10 ** 9, 'x'):
            with self.subTest(project_id=project_id), self.assertRaises(AdminInputError):
                svc.create_pipeline_token(self.db.session, self.users['admin'], name='k8-refused',
                                          product_id=self.contoso.id, project_id=project_id)
        self.assertEqual(self.db.session.query(ApiToken).count(), before)

    def test_only_admin_and_security_admin_may_post_and_nothing_is_made_otherwise(self):
        from models import ApiToken
        before = self.db.session.query(ApiToken).count()
        for role in ('po', 'dev', 'nobody'):
            self.assertEqual(self.create(role, name=f'by-{role}')[1].status_code, 403, role)
        anonymous = self.client().post('/integration/token', data=dict(self.ready(), token_name='anon'))
        self.assertEqual(anonymous.status_code, 302)
        self.assertEqual(self.db.session.query(ApiToken).count(), before)
        self.assertEqual(self.create('sec', name='by-sec')[1].status_code, 200)

    def test_a_taken_name_or_an_unfinished_selection_makes_no_token_and_says_why(self):
        from models import ApiToken
        self.create(name='taken-name')
        before = self.db.session.query(ApiToken).count()
        response = self.create(name='taken-name')[1]
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn('data-token-error', page)
        self.assertIn('A token named taken-name already exists', page)
        self.assertNotRegex(page, FULL_TOKEN)
        unfinished = self.client('admin').post('/integration/token', data={'ci': 'gitlab', 'token_name': 'no-scanner'})
        self.assertEqual(unfinished.status_code, 400)
        self.assertNotRegex(unfinished.get_data(as_text=True), FULL_TOKEN)
        self.assertEqual(self.db.session.query(ApiToken).count(), before)

    def test_no_page_of_the_wizard_for_any_role_carries_a_whole_token(self):
        paths = ['', '?ci=gitlab', '?ci=gitlab&scanner=Trivy%20Scan'] + [
            '?' + urlencode(self.ready(ci=ci)) for ci in ('gitlab', 'github', 'azure', 'jenkins', 'shell', 'curl')]
        for role in self.users:
            for path in paths:
                body = self.client(role).get('/integration' + path).get_data(as_text=True)
                self.assertNotRegex(body, FULL_TOKEN, (role, path))
            self.assertNotRegex(self.client(role).get('/integration/download?' + urlencode(self.ready()))
                                .get_data(as_text=True), FULL_TOKEN)


class PartFiveTest(WizardCase):
    """ONB-01 part 5: what the wizard tells a person about the Project, the scanner and the runner."""

    def _definition(self, **kwargs):
        from models.manual_scan import ScanDefinition
        values = dict(name='trivy-default', scanner='Trivy', options={}, extra_args=[], scope_paths=[], enabled=True,
                      project_id=self.engine.id)
        values.update(kwargs)
        row = ScanDefinition(**values)
        self.db.session.add(row)
        self.db.session.commit()
        self.addCleanup(self._drop_definition, row.id)
        return row

    def _drop_definition(self, definition_id):
        from models.manual_scan import ScanDefinition
        self.db.session.rollback()
        self.db.session.query(ScanDefinition).filter_by(id=definition_id).delete()
        self.db.session.commit()

    def test_saved_definitions_are_a_band_with_a_link_and_the_pipeline_is_the_same(self):
        before = code_on(self.page(**self.ready()))
        self._definition()
        band = 'data-status-band="saved-definitions"'
        scan_definitions = f'/project/{self.engine.id}/scan-definitions'
        step4 = self.page(**self.ready())
        self.assertIn(band, step4)
        self.assertIn('This Project has saved scan definitions; a CI-triggered run can use them.', step4)
        self.assertIn(f'href="{scan_definitions}"', step4)
        self.assertEqual(code_on(step4), before, 'no behaviour change to the generated pipeline')
        step3 = self.page(**self.ready(step='3'))
        self.assertIn(band, step3)
        self.assertEqual(step3.count(band), 1)

    def test_no_band_without_a_definition_for_a_new_project_or_a_turned_off_one(self):
        self.assertNotIn('saved-definitions', self.page(**self.ready()))
        self._definition(name='off', enabled=False)
        self.assertNotIn('saved-definitions', self.page(**self.ready()))
        self._definition(name='on')
        self.assertNotIn('saved-definitions', self.page(**self.ready(project='brand-new-project')))
        self.assertIn('saved-definitions', self.page(**self.ready()))

    def test_the_band_lists_only_the_definitions_of_the_chosen_scanner(self):
        """ONB-01-F1: a Gitleaks definition makes no band on the Trivy pipeline, and the other way round."""
        band = 'data-status-band="saved-definitions"'
        self._definition(name='gitleaks-default', scanner='Gitleaks')
        self.assertNotIn(band, self.page(**self.ready()))
        self.assertNotIn(band, self.page(**self.ready(step='3')))
        self.assertIn(band, self.page(**self.ready(scanner='Gitleaks Scan', step='3')))
        self._definition(name='trivy-default', scanner='Trivy')
        self.assertIn(band, self.page(**self.ready()))
        self.assertIn(band, self.page(**self.ready(scanner='Gitleaks Scan', step='3')))
        self.assertNotIn(band, self.page(**self.ready(scanner='Semgrep', step='3')))

    def test_a_trivy_image_definition_or_an_admin_scanner_makes_no_band_on_the_trivy_scan_pipeline(self):
        from services import integration_service as svc
        self._definition(name='image-default', scanner='Trivy Image')
        self.assertNotIn('data-status-band="saved-definitions"', self.page(**self.ready()))
        self.assertEqual(svc.definition_scanners_for(svc.builtin_choice('Trivy Scan')), {'Trivy'})
        self.assertEqual(svc.definition_scanners_for(svc.builtin_choice('Semgrep SARIF')), {'Semgrep'})
        self.assertEqual(svc.definition_scanners_for(None), set())

    def test_runner_tags_are_a_gitlab_field_and_reach_every_job(self):
        form = self.page(ci='gitlab', scanner='Trivy Scan', product_id=str(self.contoso.id),
                         project='contoso-anomaly-engine', environment='main', runner_tags='docker, linux',
                         step='3')
        self.assertRegex(form, r'id="runner_tags" name="runner_tags"[^>]*value="docker, linux"')
        for ci in ('github', 'azure', 'jenkins', 'bitbucket', 'shell', 'curl'):
            with self.subTest(ci):
                self.assertNotIn('name="runner_tags"', self.page(ci=ci, scanner='Trivy Scan'))
        code = code_on(self.page(**self.ready(runner_tags='docker, linux')))
        self.assertEqual(code.count("  tags:\n    - 'docker'\n    - 'linux'\n"), 2)
        self.assertEqual(code, expected(ci_recipes.RECIPES['Trivy Scan'], self.identity(), 'gitlab', 'full',
                                        runner_tags='docker, linux').text)
        self.assertNotIn('tags:', code_on(self.page(**self.ready())))
        bad = self.get(**self.ready(runner_tags='a b'))
        self.assertEqual(bad.status_code, 200)
        page = bad.get_data(as_text=True)
        self.assertIsNone(code_on(page))
        self.assertIn('Each runner tag may hold', page)
        self.assertIn('aria-describedby="err-runner_tags"', page)

    def test_the_scanner_card_names_the_variables_it_needs_and_never_a_value(self):
        page = self.page(ci='gitlab', scanner='Dependency Check Scan')
        self.assertIn('data-scanner-needs', page)
        for name in ('NVD_API_KEY', 'OSS_INDEX_USERNAME', 'OSS_INDEX_TOKEN'):
            self.assertIn(name, page)
        self.assertIn('SNYK_TOKEN', self.page(ci='gitlab', scanner='Snyk Scan'))
        self.assertNotIn('data-scanner-needs', self.page(ci='gitlab', scanner='Trivy Scan'))
        self.assertNotIn('data-scanner-needs', self.page(ci='gitlab', scanner='Fortify Scan'))

    def test_step_four_lists_the_variables_when_the_pipeline_runs_the_scanner(self):
        query = dict(ci='gitlab', scanner='Snyk Scan', product_id=str(self.contoso.id),
                     project='contoso-anomaly-engine', environment='main', go='1')
        full = self.page(**query, mode='full')
        self.assertIn('data-scanner-secrets', full)
        self.assertRegex(full, r'data-scanner-secrets>[^<]*<span class="m" lang="en">SNYK_TOKEN</span>')
        self.assertNotIn('data-scanner-secrets', self.page(**query, mode='upload'))
        self.assertNotIn('data-scanner-secrets', self.page(**self.ready()))

    def test_a_new_project_name_is_noted_with_a_near_name_and_escaped(self):
        page = self.page(**self.ready(project='contoso-anomaly-engin'))
        self.assertIn('contoso-anomaly-engin is a new Project in contoso', page)
        self.assertIn('Projects with a similar name already exist: contoso-anomaly-engine.', page)
        plain = self.page(**self.ready(project='zz-unrelated'))
        self.assertIn('zz-unrelated is not a Project of contoso yet', plain)
        self.assertNotIn('is a new Project in', plain)
        self.assertNotIn('not a Project of', self.page(**self.ready()))
        hostile = self.page(**self.ready(project='<b>x</b>'))
        self.assertNotIn('<b>x</b>', hostile)
        self.assertIn('&lt;b&gt;x&lt;/b&gt;', hostile)

    def test_add_another_scanner_keeps_the_choices_and_leaves_the_scanners_behind(self):
        from urllib.parse import parse_qs, urlsplit
        page = self.page(**self.ready(mode='full', runner_tags='docker', noblock='0', severity='High', test_title='Old title',
                                      service='old-service', scope='vuln'))
        href = html.unescape(re.search(r'data-add-scanner>\s*<a href="([^"]+)"', page).group(1))
        self.assertIn('Add another scanner to this pipeline', page)
        parts = urlsplit(href)
        self.assertEqual(parts.path, '/integration')
        query = parse_qs(parts.query)
        self.assertEqual(query['step'], ['2'])
        self.assertEqual({k: v[0] for k, v in query.items() if k != 'step'},
                         {'ci': 'gitlab', 'product_id': str(self.contoso.id), 'project': 'contoso-anomaly-engine',
                          'environment': 'main', 'mode': 'full', 'severity': 'High', 'noblock': '0',
                          'runner_tags': 'docker'})
        step2 = self.client('admin').get(href).get_data(as_text=True)
        self.assertIn('2. Which scanner?', step2)
        carried = dict(re.findall(r'<input type="hidden" name="([^"]*)" value="([^"]*)"', step2))
        self.assertEqual(carried.get('runner_tags'), 'docker')
        self.assertEqual(carried.get('project'), 'contoso-anomaly-engine')
        self.assertNotIn('scanner', carried)

    def test_the_first_run_card_links_to_the_upload_health(self):
        existing = self.page(**self.ready())
        self.assertIn(f'href="/project/{self.engine.id}/uploads"', existing)
        self.assertIn('CI upload health of this project', existing)
        fresh = self.page(**self.ready(project='brand-new-project'))
        self.assertRegex(fresh, r'href="/operations/uploads"[^>]*data-upload-health')
        for path in (f'/project/{self.engine.id}/uploads', '/operations/uploads'):
            with self.subTest(path):
                self.assertEqual(self.client('admin').get(path).status_code, 200)

    def test_the_ci_cards_say_which_need_docker_on_the_runner(self):
        from services import ci_targets
        page = self.page()
        self.assertEqual(page.count('data-needs-docker'), len([t for t in ci_targets.REGISTRY if t.needs_docker]))
        self.assertEqual(page.count('Needs Docker on the runner'), page.count('data-needs-docker'))

    def test_the_scanner_step_shows_where_an_upload_only_report_comes_from(self):
        sbom = self.page(ci='gitlab', scanner='CycloneDX SBOM', step='2')
        self.assertIn('data-scanner-source', sbom)
        self.assertIn('A BOM without vulnerabilities imports nothing', sbom)
        self.assertNotIn('data-scanner-source', self.page(ci='gitlab', scanner='Trivy Scan', step='2'))

    def test_the_minimum_severity_help_says_what_import_does(self):
        page = self.page(ci='gitlab', scanner='Trivy Scan')
        self.assertIn('Findings below this level are not imported.', page)
        self.assertIn('neither updates nor closes it', page)
        self.assertNotIn('still count as seen', page)


#: The wizard's flat sidebar entry (NAV-01 part 2): classes after "nav-item ", aria-current, then the icon and label.
SIDEBAR_ENTRY = (r'<a href="/integration"\s+class="nav-item %s"%s>\s*<svg[^>]*>.*?</svg>\s*%s\s*</a>')


class ShellTest(WizardCase):
    """The page's frame: the sidebar, no inline script, the Copy script's hooks and the shared snippet macro."""

    def test_the_sidebar_has_the_item_under_scans_and_marks_it_on_the_wizard(self):
        # NAV-01 part 2 (K2): Scans is a flat section, no collapsible group.
        page = self.page()
        self.assertRegex(page, SIDEBAR_ENTRY % ('active', ' aria-current="page"', 'CI integration'))
        scans = page.index('<span class="nav-section-title">Scans</span>')
        self.assertLess(scans, page.index('<a href="/integration"'))
        self.assertLess(page.index('<a href="/integration"'),
                        page.index('<span class="nav-section-title">Operations</span>'))
        self.assertNotIn('scansSubmenu', page)
        other = self.client('admin').get('/help/api/v3').get_data(as_text=True)
        self.assertRegex(other, SIDEBAR_ENTRY % ('', '', 'CI integration'))

    def test_the_templates_have_no_inline_script_and_no_event_attribute(self):
        files = list((ROOT / 'templates' / 'integration').glob('*.html')) + [
            ROOT / 'templates' / 'partials' / 'ci_snippet.html']
        self.assertGreaterEqual(len(files), 7)
        for path in files:
            text = path.read_text(encoding='utf-8')
            with self.subTest(file=path.name):
                for tag in re.findall(r'<script[^>]*>', text):
                    self.assertIn('type="application/json"', tag)                # data for the script, not script
                self.assertIsNone(re.search(r'\son[a-z]+\s*=', text))
                self.assertNotIn('javascript:', text)
        for text in (self.page(), self.page(ci='gitlab', scanner='Trivy Scan'), self.page(**self.ready())):
            region = text[text.index('data-integration-wizard'):text.index('</main>')]
            self.assertIsNone(re.search(r'\son[a-z]+\s*=\s*"', region))

    def test_the_copy_box_and_the_scripts_hooks_are_on_the_page_and_in_the_script(self):
        page = self.page(**self.ready())
        self.assertIn('data-code-copy="integrationCode"', page)
        self.assertIn('data-copy-status', page)
        self.assertIn('role="status" aria-live="polite"', page)
        script = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        for hook in ('data-code-copy', 'data-copy-status', 'integration.copied', 'integration.copy_unavailable',
                     'scannerFilter', 'integrationTree', 'data-stream-fieldset', 'function initIntegrationWizard',
                     'function initCiSnippets'):
            self.assertIn(hook, script)
        step3 = self.page(ci='gitlab', scanner='Trivy Scan')
        self.assertIn('<script type="application/json" id="integrationTree">', step3)
        self.assertIn('"name": "contoso"', step3.replace('"name":"contoso"', '"name": "contoso"'))

    def test_the_icons_the_pages_use_are_in_the_sprite(self):
        sprite = set(re.findall(r'<symbol id="([^"]+)"', (ROOT / 'static' / 'icons' / 'lucide.svg').read_text()))
        used = set()
        for path in list((ROOT / 'templates' / 'integration').glob('*.html')) + [
                ROOT / 'templates' / 'partials' / 'ci_snippet.html']:
            used |= set(re.findall(r"icon\('([a-z0-9-]+)'", path.read_text(encoding='utf-8')))
        from services import ci_targets
        used |= {t.icon for t in ci_targets.REGISTRY}
        self.assertEqual(sorted(used - sprite), [])


class TurkishTest(WizardCase):

    def test_the_pages_speak_turkish_to_a_turkish_user_and_the_generated_code_stays_english(self):
        from flask_babel import force_locale, gettext
        tr = self.users['tr']
        with force_locale('tr'):
            wanted = {key: str(gettext(key)) for key in (
                '1. Which CI tool runs your pipeline?', 'Continue', 'Runs the scanner', 'Upload only',
                '3. Where the findings go', 'Before the first run', '4. Pipeline code',
                'Copy', 'Download', 'Your choices')}
        for key, text in wanted.items():
            self.assertNotEqual(key, text, f'{key!r} has no Turkish text')
        self.assertEqual(tr.locale, 'tr')
        step1 = self.page('tr')
        self.assertIn(wanted['1. Which CI tool runs your pipeline?'], step1)
        self.assertIn(wanted['Continue'], step1)
        self.assertIn(wanted['Your choices'], step1)
        self.assertNotIn('Which CI tool runs your pipeline?', step1)
        self.assertRegex(step1, SIDEBAR_ENTRY % ('active', ' aria-current="page"', 'CI entegrasyonu'))
        step2 = self.page('tr', ci='gitlab')
        self.assertIn(wanted['Runs the scanner'], step2)
        self.assertIn(wanted['Upload only'], step2)
        self.assertNotIn('>Upload only<', step2)
        step4 = self.page('tr', **self.ready())
        self.assertIn(wanted['4. Pipeline code'], step4)
        self.assertIn(wanted['Copy'], step4)
        self.assertIn(wanted['Download'], step4)
        want = expected(ci_recipes.RECIPES['Trivy Scan'], self.identity(), 'gitlab', ci_recipes.FULL,
                        {'scope': 'vuln,secret', 'target': '.'})
        self.assertEqual(code_on(step4), want.text)                                    # the code is English for everyone
        self.assertNotIn('Pipeline code', step4)

    def test_the_script_messages_are_in_the_users_language(self):
        import json
        from flask_babel import force_locale, gettext
        page = self.page('tr')
        messages = json.loads(re.search(r'<script type="application/json" id="i18nMessages">(.*?)</script>', page,
                                        re.S).group(1))
        with force_locale('tr'):
            self.assertEqual(messages['integration.copied'], gettext('Copied.'))
            self.assertEqual(messages['integration.copy_unavailable'],
                             gettext('Copy is not available here; the text is selected.'))
        self.assertNotEqual(messages['integration.copied'], 'Copied.')

    def test_the_stream_box_speaks_turkish(self):
        from flask_babel import refresh
        refresh()                 # the class keeps one app context: drop the language an earlier request cached on `g`
        query = self.ready(environment='Stream Lab', go=None, step='3')
        page = self.page('tr', **query)
        self.assertIn('Var olan akışı sürdür', page)
        self.assertIn('Yeni bir akış başlat', page)
        self.assertIn('Gelişmiş: akışın adı', page)

    def test_every_message_the_wizard_added_to_the_catalogue_is_translated(self):
        from babel.messages.pofile import read_po
        with open(ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po', 'rb') as handle:
            catalog = read_po(handle, locale='tr')
        mine = ('templates/integration/', 'templates/partials/ci_snippet.html', 'routes/integration.py')
        found = 0
        for message in catalog:
            if not message.id or not any(loc.startswith(mine) for loc, _line in message.locations):
                continue
            found += 1
            strings = message.string if isinstance(message.string, tuple) else (message.string,)
            with self.subTest(msgid=message.id):
                self.assertTrue(all(strings), 'no Turkish text')
                self.assertNotIn('fuzzy', message.flags)
        self.assertGreater(found, 60)


class ComboboxPickerTest(WizardCase):
    """The Project and Environment boxes' suggestion list is the shared combobox (secops.js `initCombobox`), not the
    browser's datalist popup, which Safari opened far from its field (owner report 2026-10-24). The markup the server
    draws is what the script keys on: an `input[data-combobox][list]` whose datalist is on the page."""

    def input_tag(self, page, element_id):
        return re.search(r'<input\b[^>]*\bid="%s"[^>]*>' % element_id, page).group(0)

    def test_step_three_boxes_opt_into_the_combobox_and_keep_their_datalist_for_the_script(self):
        page = self.page(**self.ready(step='3', go=None))
        for field, datalist in (('project', 'projectOptions'), ('environment', 'environmentOptions')):
            with self.subTest(field=field):
                tag = self.input_tag(page, field)
                self.assertIn('data-combobox', tag)
                self.assertIn(f'list="{datalist}"', tag)
                self.assertIn(f'<datalist id="{datalist}">', page)

    def test_the_project_box_is_not_inside_a_fieldset(self):
        # A fieldset is the one element with user-agent layout rules of its own (a Safari-only collapse, 2026-09-24).
        page = self.page(**self.ready(step='3', go=None))
        before = page[:page.index(self.input_tag(page, 'project'))]
        self.assertLessEqual(before.count('<fieldset'), before.count('</fieldset>'))

    def test_every_input_that_names_a_datalist_opts_into_the_combobox(self):
        found = 0
        for path in sorted((ROOT / 'templates').rglob('*.html')):
            for tag in re.findall(r'<input\b[^>]*\slist="[^>]*>', path.read_text(encoding='utf-8')):
                found += 1
                with self.subTest(template=str(path.relative_to(ROOT))):
                    self.assertIn('data-combobox', tag)
        self.assertGreaterEqual(found, 4)

    def test_the_script_and_style_draw_a_list_under_the_body_at_the_inputs_rectangle(self):
        script = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        start = script.index('function initCombobox')
        body = script[start:script.index('window.initCombobox')]
        self.assertIn("removeAttribute('list')", body)
        self.assertIn('document.body.appendChild(listbox)', body)
        self.assertIn('getBoundingClientRect', body)
        for attribute in ("'role', 'combobox'", "'aria-expanded'", "'aria-controls'", "'aria-activedescendant'",
                          "'role', 'listbox'", "'role', 'option'"):
            self.assertIn(attribute, body)
        css = (ROOT / 'static' / 'css' / 'components.css').read_text(encoding='utf-8')
        rule = re.search(r'\.combobox-list\s*\{([^}]*)\}', css).group(1)
        self.assertIn('position: fixed', rule)
        self.assertNotRegex(rule, r'#[0-9a-fA-F]{3,8}\b')


if __name__ == '__main__':
    unittest.main()
