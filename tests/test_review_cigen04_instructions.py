"""CIGEN-04 review (2026-10-10), findings 3 to 6: what the file tells an agent to do, what takes the file down, and
what can reach it.

3. Path B has no default-branch guard. Path A says why ("branches are not part of a stream, so the scan of another
   branch would close the default branch's findings"), path B says "run it ... on the branch the person names", sends
   `close_old_findings` as the Facts block has it (true for most scanners), and the rules forbid sending any other value.
   For the shell and curl targets `default_branch` is null, so the file names no branch at all. An agent that follows
   the file faithfully on a feature branch closes the default branch's findings that the feature branch's scan does
   not report.
4. `agent_instructions._path_c` raises `AgentFileError` when the installation's `MANUAL_SCAN_SERVICE_TAG` is not a
   "plain name" (`[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}`). The setting is free text, and a tag such as `guvenlik-tarama` with
   a Turkish letter, `scan/eu` or a 41-character name makes `GET /integration/agent.md` answer "could not be generated"
   for every person and every Environment where path C applies. The route's own docstring says a path C failure "does
   not take the file with it".
5. Nothing refuses a value shaped like a secret. A dashboard API token pasted into any of the five names (or a
   `user:password@` address in a scanner's URL parameter) is written into the Facts block, the regenerate address and the
   code the file asks the agent to commit.
6. The Scans API page (`templates/manual_scans/api.html`, edited in this change) shows the token on the command line
   (`--header "Authorization: Token ${SCANS_API_TOKEN}"`), where the file and `docs/import-api-v3.md` send it to curl on
   stdin (`-H @-`).

Each test fails on the reviewed commit and passes once the point is fixed in any reasonable way. Needs PostgreSQL for
the service tag test only (tests/pg_support).
"""
import re
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from tests import pg_support  # noqa: F401  (the guard that refuses a database that is not the disposable one)

from services import agent_instructions as ai
from services import ci_generator as gen
from tests.test_cigen_04_agent_file import NORTHWIND, facts, make_result, render
from tests.test_cigen_04_wizard import SCM_URI, AgentCase

ROOT = Path(__file__).resolve().parent.parent


def section(text, heading):
    start = text.index(heading)
    end = text.find('\n## ', start + 1)
    return text[start:end if end != -1 else len(text)]


class PathBBranchGuardTest(unittest.TestCase):

    def test_path_b_does_not_send_a_closing_upload_from_whatever_branch_the_person_names(self):
        for ci in ('shell', 'curl', 'gitlab', 'github', 'azure', 'bitbucket', 'jenkins'):
            result = make_result(ci=ci, scanner='Trivy Scan')
            text = render(result).text
            path_b = section(text, '## Path B')
            with self.subTest(ci=ci):
                self.assertTrue(facts(text)['close_old_findings'], 'the premise: Trivy closes by default')
                guarded = re.search(r'default branch', path_b, re.I) or 'close_old_findings=false' in path_b
                self.assertTrue(guarded, 'path B closes findings from any branch and never mentions the default branch')


class ServiceTagTest(AgentCase):

    def setUp(self):
        super().setUp()
        from services import manual_scan_service as ms
        self.set_setting('MANUAL_SCAN_ENABLED', 'true')
        patcher = patch.object(ms, 'resolve_scm_target', return_value={'uri': SCM_URI, 'host': 'gitlab.example.com',
                                                                       'project_path': 'secops/demo-service',
                                                                       'connection_id': None})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_an_unusual_service_tag_does_not_take_the_whole_file_down(self):
        for tag in ('guvenlik-tarama', 'güvenlik', 'scan/eu', 'scan:runner', 'x' * 41):
            self.set_setting('MANUAL_SCAN_SERVICE_TAG', tag)
            response = self.agent('admin', **self.scan_selection())
            with self.subTest(tag=tag[:20]):
                self.assertEqual(response.status_code, 200, 'the file could not be generated for every person')
                self.assertEqual(facts(response.get_data(as_text=True))['environment'], 'scan-env')


class SecretShapedValueTest(unittest.TestCase):
    TOKEN = 'sec_live_' + '0123456789abcdef0123456789abcdef01234567'

    def test_a_pasted_api_token_is_not_written_into_the_file(self):
        for field in gen.IDENTITY_FIELDS:
            with self.subTest(field=field):
                try:
                    text = render(make_result(identity=replace(NORTHWIND, **{field: self.TOKEN}))).text
                except (gen.GeneratorError, ai.AgentFileError):
                    continue
                self.assertNotIn(self.TOKEN, text)

    def test_credentials_in_a_scanner_url_are_not_written_into_the_file(self):
        url = 'https://admin:hunter2-password@staging.example.com/'
        try:
            text = render(make_result(scanner='ZAP Scan', params={'url': url})).text
        except (gen.GeneratorError, ai.AgentFileError):
            return
        self.assertNotIn('hunter2-password', text)


class ScansApiPageTest(unittest.TestCase):

    def test_the_scans_api_page_does_not_put_the_token_on_a_command_line(self):
        source = (ROOT / 'templates' / 'manual_scans' / 'api.html').read_text()
        self.assertEqual(re.findall(r'--header "Authorization: Token \$\{', source), [])


if __name__ == '__main__':
    unittest.main()
