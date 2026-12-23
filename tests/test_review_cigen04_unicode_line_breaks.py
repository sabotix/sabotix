"""CIGEN-04 review (2026-10-10), finding 1: Unicode line breaks reach the generated pipeline raw.

The generator refuses a name that holds a C0 control character (`ci_generator._CONTROL`, `[\\x00-\\x1f\\x7f]`). The
characters YAML 1.1 reads as a line break besides CR and LF, NEL (U+0085), LS (U+2028) and PS (U+2029), are not in that
set, so a name that holds one is written, raw, into the literal block scalar of the generated GitLab, Azure and
Bitbucket (and GitHub) job. libyaml (PyYAML's C loader here) ends the scalar at the break and reads what follows as
YAML: a service name of 51 characters adds a top-level `evil:` mapping with its own `script:`. The agent file carries
that code byte for byte (path A and path B) and says the opposite: "a value can hold ... and still stays one line of
one code block" (its DATA blocks do escape the character as `\\u0085`, the code blocks do not).

The stream names also come from the database: `build()` takes the newest stream's `test_title` and `service` when the
person types neither, and the v3 import stores whatever `_text()` strips (even a newline). So an import token that
covers one Project can plant the name and the next person who opens the wizard (or downloads `agent.md`) for that
Environment gets the injected pipeline without typing anything.

Every test here accepts either fix: the generator (or the import) refuses the character, or the file does not carry it.
They fail on the reviewed commit.

Needs PostgreSQL for the last class only (tests/pg_support); the others build files in memory.
"""
import io
import json
import os
import unittest
import unicodedata
from dataclasses import replace

import yaml

from tests import pg_support  # noqa: F401  (the guard that refuses a database that is not the disposable one)

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import agent_instructions as ai
from services import ci_generator as gen
from services import ci_recipes, integration_service as svc
from tests.test_cigen_03_wizard import WizardCase
from tests.test_cigen_04_agent_file import NORTHWIND, make_result, render, split_blocks

NEL, LS, PS = '\u0085', ' ', ' '
#: The characters YAML 1.1 (libyaml, SnakeYAML) reads as a line break besides CR and LF, and a C1 control.
BREAKS = {'NEL': NEL, 'LS': LS, 'PS': PS, 'C1 (U+0090)': '\u0090'}
YAML_TARGETS = ('gitlab', 'github', 'azure', 'bitbucket')


def injected(br):
    """51 characters: after the first break the rest of the job is a new top-level mapping (verified with libyaml)."""
    return f'api{br}evil:{br}  script:{br}    - echo INJECTED{br}  x: |{br}    z'


def top_level_keys(text):
    doc = yaml.load(text, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
    return set(doc)


def raw_break(text):
    """The first character of `text` that ends a line in some YAML or Markdown reader, other than LF."""
    for char in text:
        if char != '\n' and (unicodedata.category(char) in ('Cc', 'Zl', 'Zp')):
            return char
    return None


class GeneratorTest(unittest.TestCase):

    def generate(self, target, **fields):
        recipe = svc.builtin_choice('Trivy Scan').recipe
        identity = gen.Identity(**{**NORTHWIND.__dict__, **fields})
        return gen.generate(recipe, identity=identity, target=target, mode=ci_recipes.FULL,
                            dashboard_url='https://secops.example.com', site_name='Example Site', overrides={})

    def test_a_unicode_line_break_in_a_name_is_refused_or_never_written_raw(self):
        for label, br in BREAKS.items():
            for field in gen.IDENTITY_FIELDS:
                for target in (*YAML_TARGETS, 'jenkins', 'shell', 'curl'):
                    with self.subTest(char=label, field=field, target=target):
                        try:
                            text = self.generate(target, **{field: f'a{br}b'}).text
                        except gen.GeneratorError:
                            continue
                        self.assertNotIn(br, text, f'{label} in {field} was written raw into the {target} output')

    def test_a_name_cannot_add_a_top_level_key_to_the_yaml_job(self):
        clean = {target: top_level_keys(self.generate(target, service='api').text) for target in YAML_TARGETS}
        for label, br in BREAKS.items():
            for target in YAML_TARGETS:
                with self.subTest(char=label, target=target):
                    try:
                        text = self.generate(target, service=injected(br)).text
                    except gen.GeneratorError:
                        continue
                    self.assertEqual(top_level_keys(text), clean[target],
                                     f'a service name with {label} changed the structure of the {target} file')

    def test_the_wizard_validation_agrees_with_the_generator(self):
        # `integration_service.validate_selection` is the wizard's own gate: it must not pass what the generator would
        # have to refuse, or the person gets a file for a selection the page called valid.
        recipe = svc.builtin_choice('Trivy Scan').recipe
        for label, br in BREAKS.items():
            identity = gen.Identity(**{**NORTHWIND.__dict__, 'service': f'a{br}b'})
            errors = svc.validate_selection(recipe, target='gitlab', mode=ci_recipes.FULL, identity=identity,
                                            dashboard_url='https://secops.example.com')
            with self.subTest(char=label):
                if not errors:
                    try:
                        text = self.generate('gitlab', service=f'a{br}b').text
                    except gen.GeneratorError:
                        self.fail('validate_selection passes a name that the generator then refuses')
                    self.assertNotIn(br, text)


class AgentFileTest(unittest.TestCase):

    def test_the_file_carries_no_raw_line_break_character(self):
        # The file's DATA blocks write the character as \uXXXX; the code blocks (path A and B) must not carry it raw.
        for label, br in BREAKS.items():
            for field in gen.IDENTITY_FIELDS:
                for ci in ('gitlab', 'azure', 'bitbucket', 'shell'):
                    with self.subTest(char=label, field=field, ci=ci):
                        try:
                            result = make_result(ci=ci, identity=replace(NORTHWIND, **{field: f'a{br}b'}))
                            text = render(result).text
                        except (gen.GeneratorError, ai.AgentFileError):
                            continue
                        self.assertIsNone(raw_break(text), f'{label} in {field} is raw in the {ci} file')

    def test_the_yaml_the_file_asks_an_agent_to_commit_keeps_its_structure(self):
        for label, br in BREAKS.items():
            for ci in ('gitlab', 'azure', 'bitbucket'):
                with self.subTest(char=label, ci=ci):
                    clean = render(make_result(ci=ci)).text
                    clean_keys = top_level_keys(self.path_a(clean))
                    try:
                        text = render(make_result(ci=ci, identity=replace(NORTHWIND, service=injected(br)))).text
                    except (gen.GeneratorError, ai.AgentFileError):
                        continue
                    self.assertEqual(top_level_keys(self.path_a(text)), clean_keys)

    @staticmethod
    def path_a(text):
        _outside, blocks = split_blocks(text)
        return next(body for info, body in blocks if info == 'yaml')


class StoredNameTest(WizardCase):
    """The stored variant: an import token plants the name, the next person who opens the wizard gets the pipeline."""

    def import_with_service(self, service):
        from services.api_token_service import generate_api_token
        _token, raw = generate_api_token('review-cigen04-importer', scopes='import', all_projects=True)
        fields = {'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'main',
                  'scan_type': 'Trivy Scan', 'test_title': 'Trivy Scan', 'service': service,
                  'close_old_findings': 'false',
                  'file': (io.BytesIO(json.dumps({
                      'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
                      'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
                          'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
                          'Severity': 'HIGH', 'Description': 'x'}]}]}).encode()), 'trivy.json')}
        client = self.app.test_client()
        return client.post('/api/v3/import-scan/', data=fields, content_type='multipart/form-data',
                           headers={'Authorization': f'Token {raw}'})

    def agent(self, **query):
        from urllib.parse import urlencode
        return self.client('admin').get('/integration/agent.md?' + urlencode(self.ready(**query)))

    def test_a_planted_stream_name_cannot_rewrite_the_pipeline(self):
        sane = self.agent(test_title='Trivy Scan', service='api')
        self.assertEqual(sane.status_code, 200, 'the selection itself must generate a file')
        clean_keys = top_level_keys(AgentFileTest.path_a(sane.get_data(as_text=True)))

        response = self.import_with_service(injected(NEL))
        if response.status_code >= 400:
            return              # the import API refuses the name: the stored vector is closed at its source
        self.assertEqual(response.status_code, 201, response.get_json())

        # Nothing typed: `build()` continues the newest stream of the Environment, the planted one.
        planted = self.agent()
        if planted.status_code == 302:
            return              # the wizard refuses to build a pipeline from that stream
        self.assertEqual(planted.status_code, 200)
        text = planted.get_data(as_text=True)
        self.assertIsNone(raw_break(text), 'the planted line break is raw in the downloaded file')
        self.assertEqual(top_level_keys(AgentFileTest.path_a(text)), clean_keys,
                         'the planted stream name added a top-level key to the pipeline the file asks to commit')


if __name__ == '__main__':
    unittest.main()
