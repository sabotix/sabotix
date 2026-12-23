"""CIGEN-04 part 2: the instructions file for a coding agent in the CI integration wizard (step 4's card,
`GET /integration/agent.md`) and path C, the platform scan section.

`test_cigen_04_agent_file.py` tests the generator; this file tests what a person gets: who may download the file and
with which headers, that the card on the page is the same text as the download, that the card is collapsed and its Copy
and Download sit in the summary row, that a token's value never reaches the file (not even on the answer that shows it),
the Turkish page around an English file, and when path C is written and what it says about each gate.

Everything runs against the test PostgreSQL (tests/pg_support), one schema per class; no network, no cluster.
"""
import html
import os
import re
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support  # noqa: F401  (the guard that refuses a database that is not the disposable one)

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import agent_instructions as ai
from services import integration_service as svc
from tests.test_cigen_03_wizard import FULL_TOKEN, WizardCase
from tests.test_cigen_04_agent_file import data_after, facts, split_blocks

AGENT_CODE = re.compile(r'<pre id="agentCode"[^>]*>(.*?)</pre>', re.S)
GENERATED_AT = re.compile(r'^generated_at: .*\n', re.M)
PATH_C = '## Path C: ask the platform to scan'
SCM_URI = 'https://gitlab.example.com/secops/demo-service'


def card_text(page):
    """The file as the card shows it (what the browser's Copy button copies)."""
    match = AGENT_CODE.search(page)
    return html.unescape(match.group(1)) if match else None


def same_file(first, second):
    """Two renderings of one file: equal but for the minute they were made."""
    return GENERATED_AT.sub('', first) == GENERATED_AT.sub('', second)


class AgentCase(WizardCase):

    @classmethod
    def seed_data(cls):
        from tests.test_cigen_03_service import Seeder
        super().seed_data()
        s = Seeder(cls.db)
        # An Environment the platform could scan (a repository address), and a Project in the same Product that only
        # the admins can see.
        cls.scan_env = s.environment(cls.engine, 'scan-env', source_code_management_uri=SCM_URI)
        cls.hidden = s.project('contoso-hidden', cls.contoso)
        cls.hidden_main = s.environment(cls.hidden, 'main')
        trivy = s.tool('Trivy Scan')
        from datetime import datetime
        s.upload(cls.hidden_main, trivy, title='Trivy Scan', service='hidden-svc', when=datetime(2026, 9, 12, 12))
        cls.db.session.commit()

    def agent(self, role='admin', **query):
        return self.client(role).get('/integration/agent.md' + ('?' + self.qs(query) if query else ''))

    @staticmethod
    def qs(query):
        from urllib.parse import urlencode
        return urlencode(query, doseq=True)

    def create(self, role='admin', name='agent-card-token', **query):
        client = self.client(role)
        return client, client.post('/integration/token', data=dict(self.ready(**query), token_name=name))

    def selection(self, **overrides):
        """A finished selection (step 4) for the Environment that has no streams, so the page needs no review step."""
        return self.ready(**overrides)

    def scan_selection(self, **overrides):
        query = {'environment': 'scan-env'}
        query.update(overrides)
        return self.ready(**query)

    def client(self, role=None):
        from flask_babel import refresh
        refresh()           # the class keeps one app context: drop the language an earlier request cached on `g`
        return super().client(role)

    def set_setting(self, key, value):
        from models.dashboard import SystemSetting
        row = self.db.session.get(SystemSetting, key)
        old = None if row is None else row.value
        if row is None:
            self.db.session.add(SystemSetting(key=key, value=value, is_secret=False))
        else:
            row.value = value
        self.db.session.commit()

        def restore():
            self.db.session.rollback()
            current = self.db.session.get(SystemSetting, key)
            if old is None and current is not None:
                self.db.session.delete(current)
            elif current is not None:
                current.value = old
            self.db.session.commit()
        self.addCleanup(restore)


class AgentFileRouteTest(AgentCase):

    def test_an_anonymous_visitor_is_sent_to_login(self):
        response = self.client().get('/integration/agent.md?' + self.qs(self.selection()))
        self.assertEqual(response.status_code, 302)
        self.assertIn('login', response.headers['Location'])

    def test_every_role_with_a_usable_selection_gets_the_file(self):
        for role in ('admin', 'sec', 'po', 'dev', 'tr'):
            with self.subTest(role=role):
                response = self.agent(role, **self.selection())
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.get_data(as_text=True).startswith('---\n'))

    def test_the_headers(self):
        response = self.agent('admin', **self.selection())
        self.assertEqual(response.headers['Content-Type'], 'text/markdown; charset=utf-8')
        self.assertEqual(response.headers['Content-Disposition'], 'attachment; filename="secops-agent-trivy-scan.md"')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(response.headers['Cache-Control'], 'no-store')

    def test_the_file_name_is_the_generators_slug_not_what_was_typed(self):
        response = self.agent('admin', **self.selection(project='evil"; filename="x.sh'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Content-Disposition'], 'attachment; filename="secops-agent-trivy-scan.md"')

    def test_the_file_says_what_the_wizard_built(self):
        text = self.agent('admin', **self.selection()).get_data(as_text=True)
        found = facts(text)
        self.assertEqual((found['product_name'], found['project_name'], found['environment']),
                         ('contoso', 'contoso-anomaly-engine', 'main'))
        self.assertEqual((found['product_id'], found['project_id']), (self.contoso.id, self.engine.id))
        self.assertEqual(found['scan_type'], 'Trivy Scan')
        self.assertEqual(found['import_url'], 'https://secops.example.com/api/v3/import-scan/')
        self.assertIn('Instructions for a coding agent', text)

    def test_a_selection_that_does_not_generate_goes_back_to_the_wizard(self):
        for query in ({'ci': 'gitlab'}, self.selection(scanner='Not A Scanner'), {}):
            response = self.agent('admin', **query)
            with self.subTest(query=query):
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.headers['Location'].startswith('/integration'))
                self.assertNotIn('agent.md', response.headers['Location'])

    def test_a_product_the_person_may_not_use_is_the_same_answer_as_one_that_does_not_exist(self):
        hidden = self.agent('nobody', **self.selection())
        missing = self.agent('nobody', **self.selection(product_id='999999'))
        self.assertEqual((hidden.status_code, missing.status_code), (302, 302))

        def unnamed(response):
            return re.sub(r'product_id=\d+', 'product_id=N', response.get_data(as_text=True))
        self.assertEqual(unnamed(hidden), unnamed(missing))

    def test_a_project_the_person_may_not_see_is_the_same_file_as_one_that_does_not_exist(self):
        hidden = self.agent('dev', **self.selection(project='contoso-hidden', service='svc')).get_data(as_text=True)
        missing = self.agent('dev', **self.selection(project='contoso-missing', service='svc')).get_data(as_text=True)
        found = facts(hidden)
        self.assertIsNone(found['project_id'])
        self.assertIsNone(found['environment_id'])
        self.assertNotIn('hidden-svc', hidden)
        self.assertEqual(dict(data_after(hidden, '## The stream every upload must land in'))['stream_status'], 'new')
        self.assertEqual(GENERATED_AT.sub('', hidden).replace('contoso-hidden', 'P'),
                         GENERATED_AT.sub('', missing).replace('contoso-missing', 'P'))

    def test_an_admin_sees_the_hidden_project_and_its_stream(self):
        text = self.agent('admin', **self.selection(project='contoso-hidden', service='hidden-svc')).get_data(as_text=True)
        self.assertEqual(facts(text)['project_id'], self.hidden.id)
        stream = dict(data_after(text, '## The stream every upload must land in'))
        self.assertEqual((stream['stream_status'], stream['imports']), ('existing', 1))

    def test_a_deep_link_without_the_stream_review_says_so_in_the_file(self):
        query = self.selection(environment='Stream Lab', service='new-svc', test_title='New Scan')
        unreviewed = self.agent('admin', **query).get_data(as_text=True)
        reviewed = self.agent('admin', **dict(query, streams_seen=str(self.lab.id))).get_data(as_text=True)
        self.assertIn('did not review the Environment\'s existing streams', unreviewed)
        self.assertNotIn('did not review', reviewed)

    def test_the_regenerate_address_is_the_wizard_page_for_a_signed_in_person(self):
        text = self.agent('admin', **self.selection()).get_data(as_text=True)
        self.assertTrue(facts(text)['regenerate_url'].startswith('https://secops.example.com/integration?'))

    def test_an_error_is_a_fixed_sentence_and_a_reference_never_the_exception(self):
        boom = ai.AgentFileError('SELECT secret FROM tokens WHERE hash = :h')
        with patch.object(ai, 'render', side_effect=boom), \
                patch('routes.integration.log_internal_error', return_value='REF-4711') as logged:
            client = self.client('admin')
            response = client.get('/integration/agent.md?' + self.qs(self.selection()))
            self.assertEqual(response.status_code, 302)
            self.assertNotIn('agent.md', response.headers['Location'])
            page = client.get(response.headers['Location']).get_data(as_text=True)
        self.assertGreaterEqual(logged.call_count, 1)
        self.assertEqual(logged.call_args.args[0], 'INTEGRATION_AGENT_FILE')
        self.assertIn('The instructions file could not be generated (reference REF-4711).', page)
        self.assertNotIn('SELECT secret', page)

    def test_the_wizard_page_without_a_file_says_so_and_stays_usable(self):
        with patch.object(ai, 'render', side_effect=ai.AgentFileTooLarge('too big')), \
                patch('routes.integration.log_internal_error', return_value='REF-9'):
            page = self.page('admin', **self.selection())
        self.assertNotIn('data-agent-card', page)
        self.assertIn('data-agent-error', page)
        self.assertIn('could not be generated (reference REF-9)', page)
        self.assertNotIn('too big', page)
        self.assertIn('id="integrationCode"', page)          # the pipeline code is still there


class AgentCardTest(AgentCase):

    def test_step_four_has_the_card_collapsed_with_copy_and_download_in_the_summary(self):
        page = self.page('admin', **self.selection())
        match = re.search(r'<details[^>]*data-agent-card[^>]*>(.*?)</details>', page, re.S)
        self.assertIsNotNone(match, 'no agent card')
        opening = re.search(r'<details[^>]*data-agent-card[^>]*>', page).group(0)
        self.assertNotRegex(opening, r'\bopen\b')
        card = match.group(1)
        summary = re.search(r'<summary[^>]*>(.*?)</summary>', card, re.S).group(1)
        self.assertIn('Use it with your AI coding agent', summary)
        self.assertRegex(summary, r'<button[^>]*data-code-copy="agentCode"')
        self.assertIn('Copy', summary)
        self.assertRegex(summary, r'<a href="/integration/agent\.md\?[^"]*"[^>]* download>')
        self.assertIn('Download .md', summary)
        self.assertIn('data-copy-status', summary)
        self.assertEqual(page.count('id="agentCode"'), 1)
        body = card[card.index('</summary>'):]
        self.assertIn('Give this file to Claude Code, Cursor or Copilot', body)
        self.assertIn('id="agentCode"', body)
        self.assertRegex(body, r'<pre id="agentCode"[^>]*lang="en"')

    def test_the_card_links_to_the_generic_version_in_the_guide(self):
        page = self.page('admin', **self.selection())
        card = re.search(r'<details[^>]*data-agent-card[^>]*>(.*?)</details>', page, re.S).group(1)
        generic = re.search(r'<div[^>]*data-agent-generic[^>]*>(.*?)</div>', card, re.S).group(1)
        self.assertIn('The generic version of this file, with example names and no ids', generic)
        self.assertIn('<a href="/docs/en/agents/secops-agent.html">user guide</a>', generic)

    def test_the_card_sits_under_the_code_card_in_the_left_column(self):
        page = self.page('admin', **self.selection())
        self.assertLess(page.index('id="integrationCode"'), page.index('data-agent-card'))
        self.assertLess(page.index('data-agent-card'), page.index('id="before-first-run"'))

    def test_the_card_is_only_on_step_four(self):
        for query in ({}, {'ci': 'gitlab'}, {'ci': 'gitlab', 'scanner': 'Trivy Scan'}):
            self.assertNotIn('data-agent-card', self.page('admin', **query))

    def test_the_download_link_carries_the_selection_and_not_the_step(self):
        page = self.page('admin', **self.selection(step='4'))
        href = html.unescape(re.search(r'<a href="(/integration/agent\.md\?[^"]*)"', page).group(1))
        self.assertIn('project=contoso-anomaly-engine', href)
        self.assertNotIn('step=', href)
        response = self.client('admin').get(href)
        self.assertEqual(response.status_code, 200)

    def test_the_card_is_the_download_byte_for_byte_but_for_the_minute(self):
        query = self.selection()
        page = self.page('admin', **query)
        downloaded = self.agent('admin', **query).get_data(as_text=True)
        self.assertTrue(same_file(card_text(page), downloaded))

    def test_every_role_that_may_open_the_wizard_sees_the_card(self):
        for role in ('admin', 'sec', 'po', 'dev'):
            with self.subTest(role=role):
                self.assertIn('data-agent-card', self.page(role, **self.selection()))

    def test_a_name_with_markup_is_escaped_in_the_card(self):
        page = self.page('admin', **self.selection(project='<script>alert(1)</script>'))
        self.assertNotIn('<script>alert(1)', page)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', AGENT_CODE.search(page).group(1))
        self.assertIn('<script>alert(1)</script>', card_text(page))      # as text, in a DATA block of the file

    def test_there_is_no_inline_script_in_the_card(self):
        page = self.page('admin', **self.selection())
        card = re.search(r'<details[^>]*data-agent-card[^>]*>(.*?)</details>', page, re.S).group(0)
        self.assertNotRegex(card, r'\son\w+\s*=')
        self.assertNotIn('<script', card.replace('&lt;script', ''))

    def test_the_answer_that_shows_a_new_token_never_puts_it_in_the_file(self):
        client, response = self.create()
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        raw = FULL_TOKEN.search(page).group(0)
        text = card_text(page)
        self.assertIsNotNone(text)
        self.assertNotIn(raw, text)
        self.assertNotRegex(text, FULL_TOKEN)
        self.assertEqual(page.count(raw), 2)                 # the shown value and its Copy button, nowhere else
        self.assertEqual(response.headers['Cache-Control'], 'no-store')

    def test_a_turkish_user_gets_a_turkish_card_around_an_english_file(self):
        from flask_babel import force_locale, gettext
        with force_locale('tr'):
            wanted = {key: str(gettext(key)) for key in (
                'Use it with your AI coding agent', 'Download .md', 'Copy',
                'Names, ids, the scan stream and the rules in one file; no token.')}
        for key, text in wanted.items():
            self.assertNotEqual(key, text, f'{key!r} has no Turkish text')
        self.assertEqual(wanted['Use it with your AI coding agent'], 'Yapay zekâ kodlama ajanınızla kullanın')
        self.assertEqual(wanted['Download .md'], '.md indir')
        page = self.page('tr', **self.selection())
        card = re.search(r'<details[^>]*data-agent-card[^>]*>(.*?)</details>', page, re.S).group(1)
        for text in wanted.values():
            self.assertIn(html.escape(text, quote=False), card.replace('&#39;', "'"))
        self.assertNotIn('Use it with your AI coding agent', card)
        english = self.agent('po', **self.selection()).get_data(as_text=True)      # the same role, so the same gates
        turkish = self.agent('tr', **self.selection()).get_data(as_text=True)
        self.assertTrue(same_file(english, turkish))
        self.assertTrue(same_file(card_text(page), english))

    def test_the_script_wires_the_card_without_inline_code(self):
        from pathlib import Path
        script = (Path(__file__).resolve().parent.parent / 'static' / 'js' / 'secops.js').read_text()
        self.assertIn('function initAgentCard', script)
        self.assertIn("'[data-agent-card] > summary'", script)
        self.assertIn('initCiSnippets(); initAgentCard();', script)


class PathCRouteTest(AgentCase):
    """Path C on the real route: the gates are read from the installation, the Environment and the person's tokens."""

    def setUp(self):
        super().setUp()
        from services import manual_scan_service as ms
        self.ms = ms
        self.set_setting('MANUAL_SCAN_ENABLED', 'true')
        patcher = patch.object(ms, 'resolve_scm_target', return_value={'uri': SCM_URI, 'host': 'gitlab.example.com',
                                                                       'project_path': 'secops/demo-service',
                                                                       'connection_id': None})
        self.resolve = patcher.start()
        self.addCleanup(patcher.stop)

    def file(self, role='admin', **overrides):
        response = self.agent(role, **self.scan_selection(**overrides))
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def scan_token(self, name, project_ids, scopes='scan'):
        from services.api_token_service import generate_api_token
        generate_api_token(name, scopes=scopes, project_ids=project_ids)
        self.db.session.commit()

        def revoke():
            from models import ApiToken
            self.db.session.rollback()
            self.db.session.query(ApiToken).filter(ApiToken.name == name).delete()
            self.db.session.commit()
        self.addCleanup(revoke)

    def gates(self, text):
        data = dict(data_after(text, PATH_C))
        return {key: data[key] for key in ('scans_enabled', 'repository_ready', 'scan_token')}

    def test_all_gates_open_writes_the_steps(self):
        self.scan_token('c-open', [self.engine.id])
        text = self.file('admin')
        self.assertEqual(self.gates(text), {'scans_enabled': True, 'repository_ready': True, 'scan_token': 'covers'})
        self.assertIn('3. Ask the person for the branch or tag', text)
        self.assertNotIn('is not available now', text)
        self.assertEqual(dict(data_after(text, PATH_C))['platform_stream'],
                         {'test_title': 'Manual Scan (Trivy)', 'service': 'manual-scan'})
        self.assertIn(f'environment_id={self.scan_env.id}', text)
        self.assertIn(f'"environment_id": {self.scan_env.id}, "ref": "<ref>", "scanner": "Trivy"', text)

    def test_the_card_carries_the_same_section(self):
        self.scan_token('c-card', [self.engine.id])
        page = self.page('admin', **self.scan_selection())
        self.assertIn(PATH_C, card_text(page))

    def test_a_person_who_may_not_list_tokens_is_asked_instead(self):
        text = self.file('dev')
        self.assertEqual(self.gates(text)['scan_token'], 'unknown')
        self.assertIn('Ask the person whether such a token exists for this Project; you cannot check.', text)
        self.assertIn('3. Ask the person for the branch or tag', text)

    def test_no_token_with_the_scan_scope_closes_that_gate(self):
        self.scan_token('c-import-only', [self.engine.id], scopes='import,read')
        text = self.file('admin')
        self.assertEqual(self.gates(text)['scan_token'], 'none')
        self.assertIn('- `scan_token`: ', text)
        self.assertIn('Path C is not available now', text)
        self.assertNotIn('3. Ask the person for the branch or tag', text)

    def test_a_token_for_another_project_does_not_open_the_gate(self):
        self.scan_token('c-other', [self.web.id])
        self.assertEqual(self.gates(self.file('admin'))['scan_token'], 'none')

    def test_switched_off_scans_are_stated_not_promised(self):
        self.set_setting('MANUAL_SCAN_ENABLED', 'false')
        self.scan_token('c-off', [self.engine.id])
        text = self.file('admin')
        self.assertEqual(self.gates(text)['scans_enabled'], False)
        self.assertIn('- `scans_enabled`: Platform scans are switched off on this installation.', text)
        self.assertNotIn('3. Ask the person for the branch or tag', text)
        self.assertNotIn('"ref": "<ref>"', text)

    def test_an_environment_without_a_scannable_repository_closes_that_gate(self):
        self.resolve.side_effect = self.ms.ScmTargetError('This Environment has no source code management URI.')
        self.scan_token('c-repo', [self.engine.id])
        text = self.file('admin')
        self.assertEqual(self.gates(text)['repository_ready'], False)
        self.assertIn('- `repository_ready`: ', text)
        self.assertNotIn('has no source code management URI', text)       # the exception text never reaches the file
        self.assertNotIn('3. Ask the person for the branch or tag', text)

    def test_every_closed_gate_is_listed_together(self):
        self.set_setting('MANUAL_SCAN_ENABLED', 'false')
        self.resolve.side_effect = self.ms.ScmTargetError('x')
        text = self.file('admin')
        self.assertEqual(re.findall(r'^- `(\w+)`: ', text[text.index(PATH_C):], re.M),
                         ['scans_enabled', 'repository_ready', 'scan_token'])

    def test_an_environment_that_does_not_exist_yet_has_no_path_c(self):
        text = self.agent('admin', **self.ready(environment='brand-new')).get_data(as_text=True)
        self.assertNotIn(PATH_C, text)
        self.resolve.assert_not_called()

    def test_a_project_the_person_may_not_see_has_no_path_c(self):
        text = self.agent('dev', **self.ready(project='contoso-hidden', environment='main')).get_data(as_text=True)
        self.assertNotIn(PATH_C, text)

    def test_a_scanner_the_platform_does_not_run_here_has_no_path_c(self):
        # Dependency-Check is a platform scanner, but the installation's list (MANUAL_SCAN_SCANNERS) is Trivy only.
        query = self.scan_selection(scanner='Dependency Check Scan', service='scan-svc')
        text = self.agent('admin', **query).get_data(as_text=True)
        self.assertEqual(facts(text)['scan_type'], 'Dependency Check Scan')
        self.assertNotIn(PATH_C, text)

    def test_the_stream_it_writes_is_not_the_ci_stream(self):
        text = self.file('admin')
        self.assertIn('**A platform scan writes its own stream.**', text)
        self.assertEqual(facts(text)['test_title'], 'Trivy Scan')
        self.assertEqual(dict(data_after(text, PATH_C))['platform_stream']['test_title'], 'Manual Scan (Trivy)')

    def test_the_file_never_names_a_v2_path_or_a_token(self):
        self.scan_token('c-clean', [self.engine.id])
        text = self.file('admin')
        self.assertNotIn('/api/v2', text)
        self.assertNotRegex(text, FULL_TOKEN)
        self.assertEqual(re.findall(r'Token (?!%s)\S+', text), [])


class PlatformScannerTest(unittest.TestCase):
    """`platform_scanner_for`: which catalog scanner the platform can run, with no database."""

    def settings(self, *scanners):
        return SimpleNamespace(scanners=scanners)

    def test_the_catalog_names_and_their_spellings_map_to_the_platform_names(self):
        both = self.settings('Trivy', 'Semgrep', 'Syft', 'OSV-Scanner', 'Dependency-Check', 'Trivy Image')
        expected = {'Trivy Scan': 'Trivy', 'Semgrep': 'Semgrep', 'CycloneDX SBOM': 'Syft', 'OSV Scan': 'OSV-Scanner',
                    'Dependency Check Scan': 'Dependency-Check'}
        for name, platform in expected.items():
            with self.subTest(name=name):
                self.assertEqual(svc.platform_scanner_for(svc.builtin_choice(name), both), platform)
        self.assertEqual(svc.platform_scanner_for(svc.builtin_choice('Semgrep SARIF'), both), 'Semgrep')

    def test_the_installations_list_decides(self):
        self.assertIsNone(svc.platform_scanner_for(svc.builtin_choice('Semgrep'), self.settings('Trivy')))
        self.assertEqual(svc.platform_scanner_for(svc.builtin_choice('Trivy Scan'), self.settings('Trivy')), 'Trivy')

    def test_trivy_image_is_never_chosen_and_other_scanners_have_none(self):
        every = self.settings('Trivy Image', 'Trivy', 'Semgrep')
        self.assertEqual(svc.platform_scanner_for(svc.builtin_choice('Trivy Scan'), every), 'Trivy')
        for name in ('Snyk Scan', 'ZAP Scan', 'SARIF', 'Gitleaks Scan'):
            with self.subTest(name=name):
                self.assertIsNone(svc.platform_scanner_for(svc.builtin_choice(name), every))
        self.assertIsNone(svc.platform_scanner_for(None, every))


if __name__ == '__main__':
    unittest.main()
