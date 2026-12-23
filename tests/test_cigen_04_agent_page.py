"""CIGEN-04 part 3: the generic instructions file in the user guide, and `llms.txt` on the public site.

What is pinned here:

- the committed copy `userdocs/agent-file/secops-agent.generic.md` is `services.agent_instructions.generic_template()`
  byte for byte (`CIGEN_UPDATE_GOLDEN=1` rewrites it; read the diff before committing). The documentation build cannot
  import the application, so this test is what keeps the guide from drifting from the code;
- the copy holds nothing of an installation: null ids, no Project or regenerate address, no token, no host but the
  documentation's example dashboard, the two tokens of the template exactly once;
- `tools/agent_file.py`: the fence is longer than any backtick run inside the file, tokens are filled once;
- `tools/llms_txt.py`: llmstxt.org's shape, absolute addresses, the agent file first;
- builds (marker `docs_build`, they need the poetry `docs` group): the page shows the file in a code block and the
  plain file is written next to it in both languages and both profiles, byte-equal to the template with the tokens
  filled; `llms.txt` exists on the public site only; `check_public.py` refuses an id, a foreign host, a token, a missing
  or broken `llms.txt`, and a file that differs between the languages.
"""
import contextlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pytest

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
USERDOCS = ROOT / 'userdocs'
TOOLS = USERDOCS / 'tools'
SNAPSHOT = USERDOCS / 'agent-file' / 'secops-agent.generic.md'
UPDATE = os.environ.get('CIGEN_UPDATE_GOLDEN') == '1'
BASE = 'https://docs.example.com/'
LANGUAGES = ('en', 'tr')
HAVE_DOCS_GROUP = all(importlib.util.find_spec(name) for name in ('mkdocs', 'material', 'pymdownx'))
NO_DOCS_GROUP = 'the poetry `docs` dependency group (mkdocs, mkdocs-material, pymdown-extensions) is not installed here'

sys.path.insert(0, str(TOOLS))
import agent_file  # noqa: E402
import build_public  # noqa: E402
import check_public  # noqa: E402
import llms_txt  # noqa: E402
import public_common  # noqa: E402


# ----------------------------------------------------------------------------------------------------------------
# The committed copy

class SnapshotTest(unittest.TestCase):

    def test_the_committed_copy_is_what_the_code_writes(self):
        from services import agent_instructions as ai
        current = ai.generic_template()
        if UPDATE:
            SNAPSHOT.write_text(current, encoding='utf-8')
        self.assertEqual(SNAPSHOT.read_text(encoding='utf-8'), current,
                         'userdocs/agent-file/secops-agent.generic.md is out of date: CIGEN_UPDATE_GOLDEN=1 rewrites it')

    def test_the_template_has_its_two_tokens_once(self):
        text = agent_file.template()
        self.assertEqual(text.count(agent_file.VERSION_TOKEN), 1)
        self.assertEqual(text.count(agent_file.TIME_TOKEN), 1)
        self.assertIn(f'app_version: "{agent_file.VERSION_TOKEN}"', text)
        self.assertIn(f'generated_at: "{agent_file.TIME_TOKEN}"', text)

    def test_the_documentation_names_the_same_file(self):
        """The page and the plain file are one text: the page's marker is replaced, nothing else is typed twice."""
        for lang in LANGUAGES:
            page = (USERDOCS / 'content' / lang / agent_file.PAGE).read_text(encoding='utf-8')
            self.assertEqual(page.count(agent_file.MARKER), 1)
            self.assertEqual(page.count(agent_file.HREF_TOKEN), 1)
            self.assertNotIn('product_id', page)


# ----------------------------------------------------------------------------------------------------------------
# tools/agent_file.py

class AgentFileModuleTest(unittest.TestCase):

    def test_the_fence_is_longer_than_any_run_inside(self):
        self.assertEqual(agent_file.fence('plain'), '```')
        self.assertEqual(agent_file.fence('a ``` b'), '````')
        self.assertEqual(agent_file.fence('a ````` b ``` c'), '``````')
        text = agent_file.template()
        marks = agent_file.fence(text)
        longest = max(len(run) for run in re.findall(r'`+', text))
        self.assertEqual(len(marks), longest + 1)

    def test_the_code_block_closes_only_at_its_own_fence(self):
        text = agent_file.fill(agent_file.template(), '1.2.3', '2026-01-01T00:00Z')
        block = agent_file.code_block(text)
        lines = block.splitlines()
        marks = agent_file.fence(text)
        self.assertEqual(lines[0], f'{marks}markdown')
        self.assertEqual(lines[-1], marks)
        self.assertEqual(sum(1 for line in lines if line.startswith(marks)), 2)
        self.assertEqual('\n'.join(lines[1:-1]) + '\n', text)

    def test_the_tokens_are_filled(self):
        text = agent_file.fill(agent_file.template(), '1.2.3', '2026-01-01T00:00Z')
        self.assertIn('app_version: "1.2.3"', text)
        self.assertIn('generated_at: "2026-01-01T00:00Z"', text)
        self.assertNotIn('@APP_VERSION@', text)
        self.assertNotIn('@GENERATED_AT@', text)

    def test_a_template_without_its_tokens_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'x.md'
            path.write_text('no tokens', encoding='utf-8')
            with self.assertRaises(agent_file.AgentFileError):
                agent_file.template(path)
            with self.assertRaises(agent_file.AgentFileError):
                agent_file.template(Path(tmp) / 'missing.md')

    def test_the_relative_address_follows_the_url_style(self):
        self.assertEqual(agent_file.href_for(False), 'secops-agent-generic.md')
        self.assertEqual(agent_file.href_for(True), '../secops-agent-generic.md')


# ----------------------------------------------------------------------------------------------------------------
# One minute in both languages' agent file (the build runs one process per language)

class AgentFileMinuteTest(unittest.TestCase):

    def setUp(self):
        saved_cache = agent_file._BUILD_TIME
        agent_file._BUILD_TIME = None
        self.addCleanup(setattr, agent_file, '_BUILD_TIME', saved_cache)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(agent_file.TIME_ENV, None)

    def test_the_env_value_is_the_build_time(self):
        os.environ[agent_file.TIME_ENV] = '2026-10-17T03:04Z'
        with mock.patch.object(agent_file, 'current_minute', return_value='1999-01-01T00:00Z'):
            self.assertEqual(agent_file.build_time(), '2026-10-17T03:04Z')

    def test_an_unset_or_blank_env_falls_back_to_the_current_minute(self):
        for value in (None, '', '   '):
            with self.subTest(value=value):
                agent_file._BUILD_TIME = None
                os.environ.pop(agent_file.TIME_ENV, None)
                if value is not None:
                    os.environ[agent_file.TIME_ENV] = value
                with mock.patch.object(agent_file, 'current_minute', return_value='2030-02-03T04:05Z'):
                    self.assertEqual(agent_file.build_time(), '2030-02-03T04:05Z')

    def test_the_value_is_read_once_per_process(self):
        os.environ[agent_file.TIME_ENV] = '2026-10-17T03:04Z'
        first = agent_file.build_time()
        os.environ[agent_file.TIME_ENV] = '2026-10-17T09:09Z'
        self.assertEqual(agent_file.build_time(), first)

    def test_the_current_minute_has_the_files_format(self):
        self.assertRegex(agent_file.current_minute(), r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}Z$')


class BuildPublicMinuteTest(unittest.TestCase):
    """``build_public.main`` hands one ``DOCS_GENERATED_AT`` to every build process."""

    def run_main(self, preset=None):
        calls = []

        def fake_run(command, **kwargs):
            calls.append((list(command), kwargs.get('env')))
            return mock.Mock(returncode=0)

        env = {k: v for k, v in os.environ.items() if k not in (agent_file.TIME_ENV, 'DOCS_VERSION')}
        if preset is not None:
            env[agent_file.TIME_ENV] = preset
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(build_public, 'SITE_DIR', Path(tmp) / 'site-public'), \
                    mock.patch.object(build_public.subprocess, 'run', side_effect=fake_run), \
                    mock.patch.object(build_public, 'assemble_root',
                                      side_effect=public_common.PublicSetupError('stop after the builds')), \
                    mock.patch.object(agent_file, 'current_minute', return_value='2031-04-05T06:07Z'), \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                code = build_public.main(['--url', BASE])
        self.assertEqual(code, 2)                           # stopped at assemble_root, after both builds
        return [(cmd, e) for cmd, e in calls if 'mkdocs' in cmd]

    def test_both_languages_get_the_same_minute(self):
        builds = self.run_main()
        self.assertEqual(len(builds), len(LANGUAGES))
        for lang, (command, env) in zip(LANGUAGES, builds):
            self.assertTrue(command[-1].endswith(f'mkdocs.public.{lang}.yml'), command)
            self.assertEqual(env[agent_file.TIME_ENV], '2031-04-05T06:07Z')

    def test_a_value_already_in_the_environment_is_kept(self):
        builds = self.run_main(preset='2026-01-02T03:04Z')
        self.assertEqual(len(builds), len(LANGUAGES))
        for _command, env in builds:
            self.assertEqual(env[agent_file.TIME_ENV], '2026-01-02T03:04Z')


class CheckAgentFileTest(unittest.TestCase):
    """``check_public.check_agent_file`` on a small site tree: one text in both languages, or a problem."""

    VERSION = '1.2.3'

    def site(self, texts):
        tmp = Path(tempfile.mkdtemp(prefix='agent-check-'))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for lang, text in texts.items():
            path = tmp / lang / agent_file.ASSET
            path.parent.mkdir(parents=True)
            path.write_text(text, encoding='utf-8')
        return tmp

    def problems(self, texts):
        problems = []
        ctx = {'base': BASE, 'version': self.VERSION, 'allowed_hosts': []}
        check_public.check_agent_file(self.site(texts), ctx, problems)
        return problems

    def filled(self, minute):
        return agent_file.fill(agent_file.template(), self.VERSION, minute)

    def test_the_same_file_in_both_languages_is_clean(self):
        text = self.filled('2026-10-17T03:04Z')
        self.assertEqual(self.problems({'en': text, 'tr': text}), [])

    def test_files_stamped_with_different_minutes_are_reported(self):
        problems = self.problems({'en': self.filled('2026-10-17T03:04Z'), 'tr': self.filled('2026-10-17T03:05Z')})
        self.assertEqual(len(problems), 1, problems)
        self.assertIn('differs between the languages', problems[0])
        self.assertTrue(problems[0].startswith(agent_file.ASSET), problems[0])

    def test_a_missing_file_is_reported(self):
        problems = self.problems({'en': self.filled('2026-10-17T03:04Z')})
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(f'tr/{agent_file.ASSET}: the generic agent instructions file is missing', problems[0])


# ----------------------------------------------------------------------------------------------------------------
# tools/llms_txt.py

class LlmsTxtTest(unittest.TestCase):
    PAGES = {'en': [('Welcome', ''), ('Instructions for your coding agent', 'agents/secops-agent/'),
                    ('Risk [acceptance]', 'governance/risk-acceptance/')],
             'tr': [('Hoş geldiniz', ''), ('Risk kabulü', 'governance/risk-acceptance/')]}

    def test_the_shape(self):
        text = llms_txt.render(BASE, 'Sabotix', '0.8.7', self.PAGES)
        lines = text.splitlines()
        self.assertEqual(lines[0], '# Sabotix')
        self.assertTrue(lines[2].startswith('> '))
        self.assertEqual([line for line in lines if line.startswith('## ')], ['## Agents', '## Docs', '## Optional'])
        self.assertIn('documentation version 0.8.7', text)
        agents = text.split('## Agents')[1].split('## Docs')[0]
        self.assertIn(f'(https://docs.example.com/en/{agent_file.ASSET})', agents)
        self.assertIn('(https://docs.example.com/en/agents/secops-agent/)', agents)
        docs = text.split('## Docs')[1].split('## Optional')[0]
        self.assertIn('- [Welcome](https://docs.example.com/en/)', docs)
        self.assertIn('- [Risk (acceptance)](https://docs.example.com/en/governance/risk-acceptance/)', docs)
        self.assertNotIn('agents/secops-agent/', docs)            # listed once, under Agents
        optional = text.split('## Optional')[1]
        self.assertIn('- [Hoş geldiniz](https://docs.example.com/tr/)', optional)
        self.assertNotIn('/en/', optional)
        self.assertTrue(text.endswith('\n'))

    def test_the_address_must_be_the_sites(self):
        with self.assertRaises(public_common.PublicSetupError):
            public_common.public_base_url('http://docs.example.com')


# ----------------------------------------------------------------------------------------------------------------
# The builds

def copy_repo(target):
    """What the public build reads: see tests/test_userdocs_public.copy_repo."""
    shutil.copytree(USERDOCS, target / 'userdocs', ignore=shutil.ignore_patterns('site', 'site-public', '__pycache__'))
    shutil.copyfile(ROOT / 'CHANGELOG.md', target / 'CHANGELOG.md')
    (target / 'services').mkdir()
    for name in ('branding_service.py', 'whats_new.py'):
        shutil.copyfile(ROOT / 'services' / name, target / 'services' / name)
    (target / 'docs').mkdir()
    shutil.copyfile(ROOT / 'docs' / 'i18n-glossary.md', target / 'docs' / 'i18n-glossary.md')
    catalogue = target / 'translations' / 'tr' / 'LC_MESSAGES'
    catalogue.mkdir(parents=True)
    shutil.copyfile(ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po', catalogue / 'messages.po')
    return target


def environment(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ('MKDOCS_PROFILE', 'DOCS_PUBLIC_URL', 'DOCS_VERSION')}
    env['NO_MKDOCS_2_WARNING'] = 'true'
    env.update(extra)
    return env


@unittest.skipUnless(HAVE_DOCS_GROUP, NO_DOCS_GROUP)
@pytest.mark.docs_build
class BuildTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix='agent-page-'))
        cls.tree = copy_repo(cls.tmp / 'tree')
        cls.version = public_common.running_version(ROOT / 'CHANGELOG.md')
        build = subprocess.run([sys.executable, str(cls.tree / 'userdocs' / 'tools' / 'build_public.py'),
                                '--verified-line', 'if-present'],
                               env=environment(DOCS_PUBLIC_URL=BASE), capture_output=True, text=True, timeout=600)
        cls.build = build
        cls.site = cls.tree / 'userdocs' / 'site-public'
        cls.content = cls.tree / 'userdocs' / 'content'
        cls.changelog = cls.tree / 'CHANGELOG.md'
        cls.inapp = {}
        for lang in LANGUAGES:
            cls.inapp[lang] = subprocess.run(
                [sys.executable, '-m', 'mkdocs', 'build', '--strict', '-f', str(cls.tree / 'userdocs' / f'mkdocs.{lang}.yml')],
                env=environment(), capture_output=True, text=True, timeout=600, cwd=cls.tree)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def copy_site(self):
        target = Path(tempfile.mkdtemp(prefix='site-', dir=self.tmp)) / 'site-public'
        shutil.copytree(self.site, target)
        return target

    def problems(self, site):
        return check_public.check(site, BASE, content=self.content, changelog=self.changelog, tag_version=None,
                                  verified_line='if-present')

    def expected_file(self, written):
        """The template with its tokens filled, in the build's own words: the version is the release, the time is
        whatever the build wrote."""
        match = re.search(r'(?m)^generated_at: "([^"]+)"$', written)
        self.assertIsNotNone(match)
        return agent_file.fill(agent_file.template(), self.version, match.group(1))

    # --- the public build -----------------------------------------------------------------------------------------

    def test_the_public_build_is_clean(self):
        self.assertEqual(self.build.returncode, 0, self.build.stdout + self.build.stderr)
        self.assertIn('check_public: 0 problem(s)', self.build.stderr)
        self.assertEqual(self.problems(self.site), [])

    def test_the_plain_file_is_written_next_to_the_page_in_both_languages(self):
        written = {lang: (self.site / lang / agent_file.ASSET).read_text(encoding='utf-8') for lang in LANGUAGES}
        self.assertEqual(written['en'], written['tr'])
        self.assertEqual(written['en'], self.expected_file(written['en']))
        self.assertIsNone(check_public.AGENT_ID_LINE.search(written['en']))

    def test_the_page_shows_the_file_in_a_code_block_with_a_download_link(self):
        for lang in LANGUAGES:
            html = (self.site / lang / 'agents' / 'secops-agent' / 'index.html').read_text(encoding='utf-8')
            with self.subTest(lang=lang):
                self.assertIn('<div class="highlight"><pre>', html)
                self.assertIn('Instructions for a coding agent: connect this repository', html)
                self.assertIn(f'app_version: "{self.version}"', html)
                self.assertIn('<a href="../secops-agent-generic.md" download>', html)
                self.assertNotIn('@APP_VERSION@', html)
                self.assertNotIn('@AGENT_FILE_HREF@', html)
                self.assertNotIn(agent_file.MARKER, html)
        en = (self.site / 'en' / 'agents' / 'secops-agent' / 'index.html').read_text(encoding='utf-8')
        self.assertIn('CI integration (in the dashboard)', en)             # the app: link became text

    def test_llms_txt_is_on_the_public_site_and_lists_what_was_built(self):
        text = (self.site / 'llms.txt').read_text(encoding='utf-8')
        self.assertTrue(text.startswith('# Sabotix\n'))
        self.assertIn(f'({BASE}en/{agent_file.ASSET})', text)
        for lang in LANGUAGES:
            sitemap = (self.site / lang / 'sitemap.xml').read_text(encoding='utf-8')
            for address in re.findall(r'<loc>([^<]+)</loc>', sitemap):
                self.assertIn(f'({address})', text)
        self.assertEqual(re.findall(r'https?://([^/\s)]+)', text), ['docs.example.com'] * len(re.findall(r'https?://', text)))

    # --- the in-app build -----------------------------------------------------------------------------------------

    def test_the_in_app_build_has_the_page_and_the_file_but_no_llms_txt(self):
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                self.assertEqual(self.inapp[lang].returncode, 0, self.inapp[lang].stdout + self.inapp[lang].stderr)
                site = self.tree / 'userdocs' / 'site' / lang
                page = (site / 'agents' / 'secops-agent.html').read_text(encoding='utf-8')
                self.assertIn('<a href="secops-agent-generic.md" download>', page)
                self.assertIn('<a href="/integration"', page)                 # the app: link became the dashboard path
                written = (site / agent_file.ASSET).read_text(encoding='utf-8')
                self.assertEqual(written, self.expected_file(written))
        self.assertFalse((self.tree / 'userdocs' / 'site' / 'llms.txt').exists())
        self.assertFalse((self.tree / 'userdocs' / 'site' / 'en' / 'llms.txt').exists())

    # --- what check_public.py catches -----------------------------------------------------------------------------

    def test_an_installation_id_in_the_file_is_caught(self):
        for key in ('product_id', 'project_id', 'environment_id'):
            with self.subTest(key=key):
                site = self.copy_site()
                path = site / 'en' / agent_file.ASSET
                path.write_text(re.sub(rf'(?m)^{key}(\s*)= null$', rf'{key}\g<1>= 412', path.read_text(encoding='utf-8')),
                                encoding='utf-8')
                found = self.problems(site)
                self.assertTrue(any('installation data' in p for p in found), found)
                self.assertTrue(any(f'{key}' in p and 'must not be in the public site' in p for p in found), found)

    def test_an_address_of_a_project_or_a_regenerate_link_is_caught(self):
        for key, value in (('project_url', 'https://secops.example.com/project/412'),
                           ('regenerate_url', 'https://secops.example.com/integration/agent.md?product=1')):
            with self.subTest(key=key):
                site = self.copy_site()
                path = site / 'tr' / agent_file.ASSET
                path.write_text(re.sub(rf'(?m)^{key}(\s*)= null$', rf'{key}\g<1>= "{value}"', path.read_text(encoding='utf-8')),
                                encoding='utf-8')
                found = self.problems(site)
                self.assertTrue(any('installation data' in p for p in found), found)

    def test_a_foreign_host_a_token_or_a_template_token_in_the_file_is_caught(self):
        cases = {
            'a real host': ('https://secops.example.com/api/', 'https://dashboard.corp.example.org/api/', 'names the host'),
            'a token': ('SECOPS_API_TOKEN', 'sec_live_0123456789abcdef0123', 'sec_live_'),
            'a written-out header': ("Authorization: Token %s", 'Authorization: Token abc123', 'must not be in the public site'),
            'a template token': ('app_version: "', 'x: "@APP_VERSION@"\napp_version: "', 'token of the template'),
        }
        for name, (old, new, expected) in cases.items():
            with self.subTest(case=name):
                site = self.copy_site()
                path = site / 'en' / agent_file.ASSET
                text = path.read_text(encoding='utf-8')
                self.assertIn(old, text)
                path.write_text(text.replace(old, new, 1), encoding='utf-8')
                found = self.problems(site)
                self.assertTrue(any(expected in p for p in found), found)

    def test_a_file_that_differs_between_the_languages_or_is_missing_is_caught(self):
        site = self.copy_site()
        path = site / 'tr' / agent_file.ASSET
        path.write_text(path.read_text(encoding='utf-8') + '\nextra\n', encoding='utf-8')
        self.assertTrue(any('differs between the languages' in p for p in self.problems(site)))
        site = self.copy_site()
        (site / 'en' / agent_file.ASSET).unlink()
        found = self.problems(site)
        self.assertTrue(any('is missing' in p and agent_file.ASSET in p for p in found), found)

    def test_llms_txt_problems_are_caught(self):
        def edit(mutate):
            site = self.copy_site()
            path = site / 'llms.txt'
            path.write_text(mutate(path.read_text(encoding='utf-8')), encoding='utf-8')
            return self.problems(site)

        site = self.copy_site()
        (site / 'llms.txt').unlink()
        self.assertTrue(any('llms.txt: is missing' in p for p in self.problems(site)))
        found = edit(lambda t: t.replace('# Sabotix', 'Sabotix', 1))
        self.assertTrue(any('H1' in p for p in found), found)
        found = edit(lambda t: re.sub(r'(?m)^> .*\n', '', t, count=1))
        self.assertTrue(any('blockquote' in p for p in found), found)
        found = edit(lambda t: t.replace('## Optional', '## Turkish', 1))
        self.assertTrue(any('no "## Optional" section' in p for p in found), found)
        found = edit(lambda t: t.replace(f'{BASE}en/start/', 'https://other.example.net/en/start/', 1))
        self.assertTrue(any('not an absolute address of this site' in p for p in found), found)
        found = edit(lambda t: t.replace(f'{BASE}en/start/sign-in-and-first-look/', f'{BASE}en/start/nowhere/', 1))
        self.assertTrue(any('not in the site' in p for p in found), found)
        found = edit(lambda t: re.sub(r'(?m)^- \[Sign in and first look\].*\n', '', t, count=1))
        self.assertTrue(any('does not list' in p and 'sign-in-and-first-look' in p for p in found), found)
        found = edit(lambda t: re.sub(r'(?m)^- \[Instructions for a coding agent \(Markdown\)\].*\n', '', t, count=1))
        self.assertTrue(any('"Agents" section does not link' in p for p in found), found)
        found = edit(lambda t: t + '\n- [x](https://evil.example.net/)\n')
        self.assertTrue(any('evil.example.net' in p for p in found), found)

    def test_a_marker_that_is_not_alone_fails_the_build(self):
        """The marker is a contract between the page and the hook: once, on a line of its own."""
        tree = copy_repo(self.tmp / 'tree-nomarker')
        for generated in (self.content).glob('*/_generated'):
            # Generated snippets (tools/gen_reference.py) are not committed; setUpClass's build wrote them.
            shutil.copytree(generated, tree / 'userdocs' / 'content' / generated.parent.name / '_generated', dirs_exist_ok=True)
        page = tree / 'userdocs' / 'content' / 'en' / agent_file.PAGE
        page.write_text(page.read_text(encoding='utf-8').replace(agent_file.MARKER + '\n', agent_file.MARKER + '\n' + agent_file.MARKER + '\n'),
                        encoding='utf-8')
        result = subprocess.run([sys.executable, '-m', 'mkdocs', 'build', '--strict', '-f', str(tree / 'userdocs' / 'mkdocs.en.yml')],
                                env=environment(), capture_output=True, text=True, timeout=600, cwd=tree)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('must be on a line of its own, once', result.stdout + result.stderr)
