"""INTG-14 part B: the connection form's "What this token needs" card and the GitLab setup card. (The note on the
legacy `GITLAB_API_TOKEN` setting left with the SCM Integration tab, INTG-SCM-TAB-RETIRE-01 part D: the connection form
is the one place that names the scopes.)

- One card per provider the table covers (not Jira), a block per credential kind, drawn from `scopes.py`: every scope the
  table names for a kind is on the page, the Copy button's text is the table's `Checklist.text`, and no template spells
  a scope name of its own.
- The list that depends on the Issues box is drawn for both states; the server hides the one the box does not say
  (`data-issues-only`), the form script switches them.
- The Copy button reuses the CI snippet's (`data-code-copy`, `initCiSnippets`): no new script.
"""
import html
import os
import re
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
TOKEN = 'glpat-INTG14B-PAGE-5c1e'
PUBLIC_ADDRESS = '203.0.113.14'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
TEMPLATES = ('templates/config/_token_checklist.html', 'templates/config/integration_connection_form.html',
             'templates/settings.html')


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


class _PageCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def setUp(self):
        from models import User, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        if not db.session.get(User, 'intg14b-admin'):
            user = User(id='intg14b-admin', name='intg14b-admin', email='intg14b-admin@test.example')
            user.role = 'admin'
            db.session.add(user)
            db.session.commit()
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to(PUBLIC_ADDRESS))
        resolver.start()
        self.addCleanup(resolver.stop)

    def tearDown(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, IssueLink, SystemSetting
        from models.native import NativeIntegrationConnection
        self.db.session.query(IssueLink).delete()
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('INTEGRATION_CONNECTION_%') | SystemSetting.key.in_(LEGACY_ENV)).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.target_type == 'integration_connection').delete()
        self.db.session.commit()

    def admin(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'intg14b-admin'
            sess['_fresh'] = True
        return client

    def new_page(self):
        response = self.admin().get('/config/integrations/new')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def saved_gitlab(self, **overrides):
        data = {'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'Company GitLab',
                'web_url': 'https://gitlab.corp.example', 'api_url': '', 'auth_kind': 'private_token', 'secret': TOKEN,
                'ca_bundle_pem': '', 'scm_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        response = self.admin().post('/config/integrations/new', data={k: v for k, v in data.items() if v is not None})
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:500])
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).one()

    def edit_page(self, connection):
        response = self.admin().get(f'/config/integrations/{connection.id}/edit')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)


def cards(page):
    """{provider: (hidden, the card's HTML)} of the "What this token needs" cards on a form page."""
    found = {}
    for chunk in page.split('<div class="card token-needs"')[1:]:
        opening, _, rest = chunk.partition('>')
        provider = re.search(r'data-provider-only="(\w+)"', opening).group(1)
        body = rest.split('<div class="card"', 1)[0]
        found[provider] = (' hidden' in opening, body)
    return found


def copy_text(card, code_id):
    match = re.search(r'<pre id="%s"[^>]*>(.*?)</pre>' % re.escape(code_id), card, re.S)
    assert match, code_id
    return html.unescape(match.group(1))


class CardsTest(_PageCase):

    def test_every_provider_of_the_table_has_exactly_one_card_and_jira_has_none(self):
        from services.integrations import scopes
        page = self.new_page()
        found = cards(page)
        self.assertEqual(sorted(found), sorted(scopes.supported_providers()))
        self.assertEqual(page.count('data-token-needs'), len(found))
        self.assertNotIn('data-provider-only="jira" data-token-needs', page)

    def test_only_the_chosen_providers_card_is_shown(self):
        found = cards(self.new_page())
        self.assertFalse(found['gitlab'][0])
        for provider in ('github', 'azure_devops', 'bitbucket'):
            self.assertTrue(found[provider][0], provider)

    def test_each_credential_kind_has_a_block_with_its_kinds_and_editions(self):
        from services.integrations import scopes
        found = cards(self.new_page())
        for provider in scopes.supported_providers():
            for block, _drawn in scopes.form_checklists(provider):
                marks = f'data-auth-only="{" ".join(block.auth_kinds)}"'
                if block.editions:
                    marks += f' data-edition-only="{" ".join(block.editions)}"'
                with self.subTest(provider=provider, marks=marks):
                    self.assertIn(marks, found[provider][1])

    def test_the_block_of_the_chosen_kind_is_shown_and_the_others_are_hidden(self):
        card = cards(self.new_page())['gitlab'][1]
        self.assertRegex(card, r'data-token-block data-auth-only="private_token bearer">')
        self.assertRegex(cards(self.new_page())['github'][1], r'data-token-block data-auth-only="github_app" hidden>')

    def test_every_scope_the_table_names_is_on_the_page_in_its_providers_card(self):
        from services.integrations import scopes
        found = cards(self.new_page())
        for provider in scopes.supported_providers():
            for _block, drawn in scopes.form_checklists(provider):
                for key, _title, off, on in drawn:
                    for checklist in (off, on):
                        for scope in checklist.scopes:
                            with self.subTest(provider=provider, kind=key, scope=scope):
                                self.assertIn(html.escape(scope), found[provider][1])

    def test_the_copy_button_copies_the_tables_text(self):
        from services.integrations import scopes
        card = cards(self.new_page())['gitlab'][1]
        for suffix, issues in (('off', False), ('on', True)):
            code_id = f'token-needs-gitlab-private_token-{suffix}'
            self.assertIn(f'data-code-copy="{code_id}"', card)
            self.assertEqual(copy_text(card, code_id), scopes.checklist('gitlab', None, 'private_token', issues).text)
        self.assertIn('read_api', copy_text(card, 'token-needs-gitlab-private_token-off'))
        self.assertIn('read_repository', copy_text(card, 'token-needs-gitlab-private_token-off'))
        self.assertRegex(copy_text(card, 'token-needs-gitlab-private_token-on'), r'(?m)^  api$')

    def test_the_copy_box_is_the_ci_snippet_the_existing_script_wires(self):
        card = cards(self.new_page())['gitlab'][1]
        self.assertIn('data-ci-snippet', card)
        self.assertIn('data-copy-status', card)
        script = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        self.assertIn("root.querySelectorAll('[data-code-copy]')", script)
        self.assertIn('initCiSnippets();', script)

    def test_github_draws_its_fine_grained_and_its_classic_token(self):
        card = cards(self.new_page())['github'][1]
        self.assertIn('Fine-grained token (recommended)', card)
        self.assertIn('Classic token', card)
        self.assertIn('data-token-variant="pat"', card)
        self.assertIn('data-token-variant="pat_classic"', card)
        self.assertIn('id="token-needs-github-pat-off"', card)
        self.assertIn('id="token-needs-github-pat-on"', card)
        # The classic token asks for `repo` with Issues on or off: one list.
        self.assertIn('id="token-needs-github-pat_classic"', card)
        self.assertNotIn('token-needs-github-pat_classic-off', card)

    def test_azure_devops_has_a_block_per_edition_for_the_personal_access_token(self):
        card = cards(self.new_page())['azure_devops'][1]
        self.assertIn('data-auth-only="basic_pat" data-edition-only="cloud"', card)
        self.assertIn('data-auth-only="basic_pat" data-edition-only="self_hosted"', card)
        self.assertIn('data-auth-only="entra_secret entra_certificate" data-edition-only="cloud"', card)
        self.assertIn('Readers', card)

    def test_bitbucket_has_no_issue_rows_and_draws_each_list_once(self):
        card = cards(self.new_page())['bitbucket'][1]
        self.assertNotIn('data-issues-only', card)
        self.assertNotIn('data-token-feature="issues"', card)
        self.assertIn('data-token-feature="dependency_updates"', card)

    def test_the_old_permission_sentences_are_gone_from_the_form(self):
        page = self.new_page()
        self.assertNotIn('Required App permissions', page)
        self.assertNotIn('Repository permissions: Metadata read', page)
        self.assertNotIn('the five read:', page)


class IssuesStateTest(_PageCase):

    def test_with_issues_ticked_the_issues_list_is_shown(self):
        card = cards(self.new_page())['gitlab'][1]
        self.assertIn('<div data-issues-only="off" hidden>', card)
        self.assertIn('<div data-issues-only="on">', card)
        self.assertRegex(card, r'<tr data-token-feature="issues" data-issues-only="on">')
        self.assertRegex(card, r'<tr data-token-feature="user_lookup" data-issues-only="on">')
        self.assertRegex(card, r'<tr data-token-feature="discovery">')

    def test_with_issues_unticked_the_read_only_list_is_shown(self):
        connection = self.saved_gitlab(issues_enabled=None)
        self.assertFalse(connection.issues_enabled)
        card = cards(self.edit_page(connection))['gitlab'][1]
        self.assertIn('<div data-issues-only="off">', card)
        self.assertIn('<div data-issues-only="on" hidden>', card)
        self.assertRegex(card, r'<tr data-token-feature="issues" data-issues-only="on" hidden>')

    def test_the_form_script_switches_them_with_the_issues_box(self):
        script = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        body = script.split('function initIntegrationConnectionForm', 1)[1].split(
            'window.initIntegrationConnectionForm', 1)[0]
        self.assertIn("document.querySelectorAll('[data-issues-only]')", body)
        self.assertIn("el.dataset.issuesOnly === 'on'", body)
        self.assertIn('syncIssuesOnly();', body)
        self.assertIn("issues.addEventListener('change', syncIssuesOnly)", body)
        self.assertNotIn('innerHTML', body)


class GitlabSetupCardTest(_PageCase):

    def test_gitlab_has_a_creating_the_token_card_like_the_others(self):
        page = self.new_page()
        card = page.split('data-gitlab-setup', 1)[1].split('<div class="card"', 1)[0]
        self.assertIn('Creating the token', card)
        self.assertIn('Reporter', card)
        self.assertIn('Never paste a token anywhere but this form', card)
        self.assertRegex(page, r'data-provider-only="gitlab" data-gitlab-setup>')
        self.assertRegex(page, r'data-provider-only="github" data-github-app-setup hidden>')


class TemplateRulesTest(unittest.TestCase):
    """The matrix is the single source, and the design system's rules (the frontend design-system rules) hold for the card."""

    def test_no_template_spells_a_distinctive_scope_of_the_table(self):
        from services.integrations import scopes
        names = set()
        for kinds in scopes.PROFILES.values():
            for profile in kinds.values():
                for item in profile.requirements:
                    names.update(item.scopes)
                    names.update(item.alternatives)
                names.update(profile.avoid)
        # `api`, `repo`, `repository` and `pullrequest` are ordinary words in these templates.
        distinctive = sorted(name for name in names if re.search(r'[:._ ]', name))
        self.assertIn('read_api', distinctive)
        self.assertIn('vso.code', distinctive)
        for template in TEMPLATES:
            source = (ROOT / template).read_text(encoding='utf-8')
            for name in distinctive:
                with self.subTest(template=template, scope=name):
                    self.assertIsNone(re.search(r'(?<![\w.:-])%s(?![\w.:-])' % re.escape(name), source))

    def test_the_card_has_no_inline_script_no_handler_and_no_raw_colour(self):
        source = (ROOT / 'templates/config/_token_checklist.html').read_text(encoding='utf-8')
        self.assertNotIn('<script', source)
        self.assertIsNone(re.search(r'\son[a-z]+=', source))
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotRegex(source, r'(?i)\b(?:rgb|hsl)a?\(')

    def test_every_icon_of_the_card_is_in_the_sprite(self):
        sprite = (ROOT / 'static/icons/lucide.svg').read_text(encoding='utf-8')
        source = (ROOT / 'templates/config/_token_checklist.html').read_text(encoding='utf-8')
        names = set(re.findall(r"icon\('([a-z0-9-]+)'", source))
        self.assertEqual({'copy', 'list-checks', 'eye-off'}, names)
        self.assertEqual(sorted(n for n in names if f'<symbol id="{n}"' not in sprite), [])

    def test_the_card_uses_the_component_macros(self):
        source = (ROOT / 'templates/config/_token_checklist.html').read_text(encoding='utf-8')
        self.assertIn("{% import 'partials/components.html' as ui %}", source)
        self.assertIn('ui.chip(', source)


if __name__ == '__main__':
    unittest.main()
