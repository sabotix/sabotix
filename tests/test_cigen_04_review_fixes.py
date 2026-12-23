"""CIGEN-04 review fixes (2026-10-10), F1 to F6: the author's side of the reviewer's tests.

The reviewer's own tests are `tests/test_review_cigen04_*.py` (they accept either fix). These pin the fixes that were
chosen: the characters and secret shapes `services/name_safety` refuses, where each part refuses them (the generator,
the wizard, the imports), that an old stream with such a name is not offered, the branch guard of path B, the gate
sentence of path C, and the Scans API page.

Needs PostgreSQL (tests/pg_support) for the classes that use a database.
"""
import io
import json
import os
import re
import unittest
from dataclasses import replace

from tests import pg_support  # noqa: F401  (the guard that refuses a database that is not the disposable one)

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import agent_instructions as ai
from services import ci_generator as gen
from services import ci_recipes, integration_service as svc, name_safety
from tests.test_cigen_03_wizard import WizardCase
from tests.test_cigen_04_agent_file import NORTHWIND, facts, make_result, render, split_blocks
from tests.test_cigen_04_wizard import AgentCase

LINE_ENDS = {'NEL': '\u0085', 'LS': ' ', 'PS': ' ', 'C1': '\u009b', 'LF': '\n', 'CR': '\r', 'NUL': '\x00',
             'DEL': '\x7f', 'TAB': '\t'}
SECRETS = {
    'our token': 'sec_live_0123456789abcdef0123456789abcdef01234567',
    'gitlab': 'glpat-abcdefghij0123456789',
    'github': 'ghp_abcdefghijklmnopqrstuvwxyz0123456789',
    'github fine grained': 'github_pat_11ABCDEFG0123456789_abcdefghijklmnop',
    'aws': 'AKIAABCDEFGHIJKLMNOP',
    'slack': 'xoxb-1234567890-abcdefghij',
    'jwt': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop',
    'private key': '-----BEGIN RSA PRIVATE KEY-----',
    'key=value': 'api_key=0123456789abcdef',
    'password in the address': 'https://admin:hunter2@staging.example.com/',
    'user in the address': 'https://deploy@staging.example.com/',
}
#: CIGEN-04-F1: the invisible and direction-changing format characters a name may not hold, one entry per code point.
INVISIBLE_CHARS = {f'U+{code:04X}': chr(code) for code in
                   (*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)}
#: Format characters (Cf) a name may hold: LRM and RLM (right-to-left scripts need them) and the rest of Cf.
ALLOWED_FORMAT_CHARS = {'LRM U+200E': '\u200e', 'RLM U+200F': '\u200f', 'soft hyphen U+00AD': '\u00ad',
                        'ALM U+061C': '\u061c', 'function application U+2061': '\u2061'}
PLAIN = ('contoso-anomaly-engine', 'Trivy Scan', 'Token Management Service', 'billing-api', 'Tag Release',
         'https://staging.example.com/path?x=1&y=a@b', 'user@example.com', 'Güvenlik Servisi', 'scan/eu',
         'Basic authentication-gateway-service', 'token rotation job')


class NameSafetyTest(unittest.TestCase):

    def test_line_ends_and_control_characters_are_control(self):
        for label, char in LINE_ENDS.items():
            with self.subTest(char=label):
                self.assertEqual(name_safety.problem(f'a{char}b'), 'control')

    def test_the_invisible_format_characters_are_refused_wherever_they_stand(self):
        self.assertEqual(len(INVISIBLE_CHARS), 5 + 4 + 3 + 1 + 1)
        for label, char in INVISIBLE_CHARS.items():
            for text in (f'a{char}b', f'{char}ab', f'ab{char}', char):
                with self.subTest(char=label, text=text):
                    self.assertEqual(name_safety.problem(text), 'invisible')
                    self.assertTrue(name_safety.has_invisible(text))

    def test_the_invisible_refusal_names_the_field_and_never_the_value(self):
        for label, char in INVISIBLE_CHARS.items():
            with self.subTest(char=label):
                sentence = name_safety.refusal('service', f'safe{char}txt.exe')
                self.assertEqual(sentence, 'service may not contain an invisible or direction-changing character.')
                self.assertNotIn(char, sentence)

    def test_lrm_rlm_and_the_other_format_characters_stay_allowed(self):
        for label, char in ALLOWED_FORMAT_CHARS.items():
            for text in (f'a{char}b', f'\u05e9\u05dc\u05d5\u05dd{char}'):
                with self.subTest(char=label, text=text):
                    self.assertIsNone(name_safety.problem(text))
                    self.assertIsNone(name_safety.refusal('service', text))
        self.assertIsNone(name_safety.problem('\u05e9\u05dc\u05d5\u05dd \u200f(Shalom)\u200e'))

    def test_a_control_character_is_still_named_before_an_invisible_one(self):
        self.assertEqual(name_safety.problem('a\n\u202eb'), 'control')

    def test_the_code_block_rule_is_unchanged(self):
        # `raw_control` is what a code block of the file may not hold; F1 does not widen it (the DATA blocks draw the
        # invisible characters as \\uXXXX instead).
        for label, char in INVISIBLE_CHARS.items():
            with self.subTest(char=label):
                self.assertIsNone(name_safety.raw_control(f'a{char}b'))

    def test_secret_shapes_are_secret(self):
        for label, value in SECRETS.items():
            with self.subTest(secret=label):
                self.assertEqual(name_safety.problem(value), 'secret')
                self.assertEqual(name_safety.problem(f'x {value} y'), 'secret')

    def test_ordinary_names_are_neither(self):
        for value in PLAIN:
            with self.subTest(value=value):
                self.assertIsNone(name_safety.problem(value))

    def test_the_import_sentence_names_the_field(self):
        self.assertEqual(name_safety.refusal('service', 'a\u0085b'),
                         'service may not contain a line break or another control character.')
        self.assertIn('looks like a secret', name_safety.refusal('service', SECRETS['gitlab']))
        self.assertIsNone(name_safety.refusal('service', 'api'))

    def test_a_code_block_may_hold_lf_and_tab_only(self):
        self.assertIsNone(name_safety.raw_control('a\n\tb'))
        for label in ('NEL', 'LS', 'PS', 'C1', 'CR', 'NUL', 'DEL'):
            with self.subTest(char=label):
                self.assertEqual(name_safety.raw_control(f'a{LINE_ENDS[label]}b'), LINE_ENDS[label])


class GeneratorTest(unittest.TestCase):
    """The part of F1 and F5 that is a production fix: the CI generators of CIGEN-02 read the same rules."""

    def generate(self, recipe_name='Trivy Scan', target='gitlab', params=None, **fields):
        recipe = svc.builtin_choice(recipe_name).recipe
        identity = gen.Identity(**{**NORTHWIND.__dict__, **fields})
        return gen.generate(recipe, identity=identity, target=target, mode=ci_recipes.UPLOAD if target == 'curl' else
                            ci_recipes.FULL, dashboard_url='https://secops.example.com', site_name='Example Site',
                            overrides={}, params=params)

    def test_no_target_writes_a_secret_shaped_name(self):
        for target in gen.TARGETS:
            for field in gen.IDENTITY_FIELDS:
                for label in ('our token', 'password in the address', 'jwt'):
                    with self.subTest(target=target, field=field, secret=label):
                        with self.assertRaises(gen.GeneratorError) as raised:
                            self.generate(target=target, **{field: SECRETS[label]})
                        self.assertIn('looks like a secret', str(raised.exception))
                        self.assertNotIn(SECRETS[label], str(raised.exception))

    def test_a_scanner_url_with_credentials_is_refused(self):
        for target in gen.TARGETS:
            with self.subTest(target=target):
                with self.assertRaises(gen.GeneratorError):
                    self.generate('ZAP Scan', target, params={'url': 'https://admin:hunter2@staging.example.com/'})
        ok = self.generate('ZAP Scan', 'gitlab', params={'url': 'https://staging.example.com/'})
        self.assertIn('https://staging.example.com/', ok.text)

    def test_no_target_writes_a_line_end_of_any_kind(self):
        for target in gen.TARGETS:
            for field in gen.IDENTITY_FIELDS:
                for label in ('NEL', 'LS', 'PS', 'C1'):
                    with self.subTest(target=target, field=field, char=label):
                        with self.assertRaises(gen.GeneratorError):
                            self.generate(target=target, **{field: f'a{LINE_ENDS[label]}b'})

    def test_no_target_writes_an_invisible_or_direction_changing_character(self):
        for field in gen.IDENTITY_FIELDS:
            for label, char in INVISIBLE_CHARS.items():
                with self.subTest(field=field, char=label):
                    with self.assertRaises(gen.GeneratorError) as raised:
                        self.generate(target='gitlab', **{field: f'safe{char}txt.exe'})
                    self.assertIn('invisible or direction-changing', str(raised.exception))
                    self.assertNotIn(char, str(raised.exception))
        for target in gen.TARGETS:
            for field in gen.IDENTITY_FIELDS:
                for label in ('U+202E', 'U+200B'):
                    with self.subTest(target=target, field=field, char=label):
                        with self.assertRaises(gen.GeneratorError):
                            self.generate(target=target, **{field: f'a{INVISIBLE_CHARS[label]}b'})

    def test_a_scanner_parameter_refuses_them_too(self):
        for label, char in INVISIBLE_CHARS.items():
            with self.subTest(char=label):
                with self.assertRaises(gen.GeneratorError):
                    self.generate('ZAP Scan', 'gitlab', params={'url': f'https://staging.example.com/{char}'})

    def test_lrm_and_rlm_still_generate_in_every_target(self):
        for target in gen.TARGETS:
            for label, char in ALLOWED_FORMAT_CHARS.items():
                with self.subTest(target=target, char=label):
                    self.assertTrue(self.generate(target=target, service=f'\u05e9\u05dc\u05d5\u05dd{char}').text)

    def test_the_routing_generator_reads_the_same_rules(self):
        for value in (SECRETS['our token'], 'a b', 'a\u0085b', 'a\u202eb', 'a\u200bb'):
            with self.subTest(value=value[:12]):
                with self.assertRaises(gen.GeneratorError):
                    gen.generate_routing(product_name=value, target='shell', dashboard_url='https://secops.example.com',
                                         site_name='Example Site')

    def test_a_clean_selection_still_generates_for_every_target(self):
        for target in gen.TARGETS:
            with self.subTest(target=target):
                self.assertTrue(self.generate(target=target).text)

    def test_the_wizard_gate_agrees_with_the_generator(self):
        recipe = svc.builtin_choice('Trivy Scan').recipe
        for field in gen.IDENTITY_FIELDS:
            for label, value in (('secret', SECRETS['gitlab']), ('line end', 'a b')):
                identity = gen.Identity(**{**NORTHWIND.__dict__, field: value})
                errors = svc.validate_selection(recipe, target='gitlab', mode=ci_recipes.FULL, identity=identity,
                                                dashboard_url='https://secops.example.com')
                with self.subTest(field=field, kind=label):
                    self.assertEqual([e.field for e in errors], [svc.IDENTITY_LABELS[field][0]])
                    expected = 'looks like a secret' if label == 'secret' else 'control character'
                    self.assertIn(expected, errors[0].message)

    def test_the_wizard_gate_refuses_each_invisible_character_like_the_generator(self):
        recipe = svc.builtin_choice('Trivy Scan').recipe
        for field in gen.IDENTITY_FIELDS:
            for label, char in INVISIBLE_CHARS.items():
                identity = gen.Identity(**{**NORTHWIND.__dict__, field: f'safe{char}txt.exe'})
                errors = svc.validate_selection(recipe, target='gitlab', mode=ci_recipes.FULL, identity=identity,
                                                dashboard_url='https://secops.example.com')
                with self.subTest(field=field, char=label):
                    self.assertEqual([e.field for e in errors], [svc.IDENTITY_LABELS[field][0]])
                    self.assertIn('invisible or direction-changing character', errors[0].message)
                    self.assertNotIn(char, errors[0].message)

    def test_the_wizard_gate_takes_lrm_and_rlm(self):
        recipe = svc.builtin_choice('Trivy Scan').recipe
        for field in gen.IDENTITY_FIELDS:
            for label, char in ALLOWED_FORMAT_CHARS.items():
                identity = gen.Identity(**{**NORTHWIND.__dict__, field: f'\u05e9\u05dc\u05d5\u05dd{char}'})
                with self.subTest(field=field, char=label):
                    self.assertEqual(svc.validate_selection(recipe, target='gitlab', mode=ci_recipes.FULL,
                                                            identity=identity,
                                                            dashboard_url='https://secops.example.com'), [])

    def test_a_scanner_url_with_credentials_is_a_sentence_at_the_wizard_field(self):
        recipe = svc.builtin_choice('ZAP Scan').recipe
        errors = svc.validate_selection(recipe, target='gitlab', mode=ci_recipes.FULL, identity=NORTHWIND,
                                        params={'url': 'https://admin:hunter2@staging.example.com/'},
                                        dashboard_url='https://secops.example.com')
        self.assertEqual([e.field for e in errors], ['url'])
        self.assertIn('looks like a secret', errors[0].message)
        self.assertNotIn('hunter2', errors[0].message)


class AgentFileTest(unittest.TestCase):

    def test_no_secret_is_written_even_when_a_result_is_built_by_hand(self):
        # The generator already refuses; the file checks again, because a result can be built from stored data.
        result = make_result()
        pairs = [('product_name', SECRETS['our token'])]
        with self.assertRaises(ai.AgentFileError):
            ai._data_block(pairs)
        self.assertTrue(result.ok)

    def test_a_code_block_with_a_line_end_is_refused(self):
        for label in ('NEL', 'LS', 'PS', 'C1'):
            with self.subTest(char=label):
                with self.assertRaises(ai.AgentFileError):
                    ai._block('sh', f'echo a{LINE_ENDS[label]}b')
        self.assertEqual(ai._block('sh', 'echo a\n\techo b')[1], 'echo a\n\techo b')

    def test_path_b_checks_the_branch_whenever_the_upload_closes(self):
        for ci in ('shell', 'curl', 'gitlab', 'github', 'azure', 'bitbucket', 'jenkins'):
            text = render(make_result(ci=ci, scanner='Trivy Scan')).text
            path_b = text[text.index('## Path B'):]
            with self.subTest(ci=ci):
                self.assertTrue(facts(text)['close_old_findings'])
                self.assertIn('**Check the branch first.**', path_b)
                self.assertIn('git branch --show-current', path_b)
                self.assertIn('git symbolic-ref --short refs/remotes/origin/HEAD', path_b)
                self.assertIn('stop and tell the person', path_b)
                self.assertIn('do not change `close_old_findings` to get around this', path_b)
                self.assertNotIn('on the branch the person names', path_b)
        # The rule that forbids another close_old_findings value stays.
        self.assertIn('send `close_old_findings` with a', text)

    def test_path_b_has_no_branch_step_when_nothing_is_closed(self):
        text = render(make_result(ci='shell', close=False)).text
        self.assertFalse(facts(text)['close_old_findings'])
        self.assertNotIn('Check the branch first', text)


class ScansApiPageTest(unittest.TestCase):

    def test_the_token_goes_to_curl_on_stdin_in_every_example(self):
        from pathlib import Path
        source = (Path(__file__).resolve().parent.parent / 'templates' / 'manual_scans' / 'api.html').read_text()
        self.assertNotIn('--header "Authorization', source)
        self.assertEqual(source.count("printf 'Authorization: Token %s\\n'"), 3)
        self.assertEqual(source.count('-H @-'), 3)


class ImportRefusalTest(WizardCase):
    """F1 and F5 at the source: where a name is accepted for storing."""

    def v3(self, **overrides):
        from services.api_token_service import generate_api_token
        if not hasattr(self.__class__, '_raw_token'):
            _token, self.__class__._raw_token = generate_api_token('fix-cigen04-importer', scopes='import',
                                                                   all_projects=True)
            self.db.session.commit()
        raw = self.__class__._raw_token
        fields = {'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'main',
                  'scan_type': 'Trivy Scan', 'test_title': 'Trivy Scan', 'service': 'api',
                  'close_old_findings': 'false'}
        fields.update(overrides)
        report = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
                             'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
                                 'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash',
                                 'InstalledVersion': '1.0.0', 'Severity': 'HIGH', 'Description': 'x'}]}]})
        fields['file'] = (io.BytesIO(report.encode()), 'trivy.json')
        return self.app.test_client().post('/api/v3/import-scan/', data=fields, content_type='multipart/form-data',
                                           headers={'Authorization': f'Token {raw}'})

    def test_v3_refuses_a_line_end_in_each_name_and_names_the_field(self):
        for field in ('product_name', 'project_name', 'environment', 'test_title', 'service'):
            for label in ('NEL', 'LS', 'PS', 'C1', 'LF'):
                with self.subTest(field=field, char=label):
                    response = self.v3(**{field: f'a{LINE_ENDS[label]}b'})
                    self.assertEqual(response.status_code, 422)
                    body = response.get_json()
                    self.assertEqual(body.get('field'), field)
                    self.assertIn('control character', json.dumps(body))

    def test_v3_refuses_each_invisible_character_and_names_the_field(self):
        for label, char in INVISIBLE_CHARS.items():
            for field in ('product_name', 'project_name', 'environment', 'test_title', 'service'):
                if field != 'service' and label not in ('U+202E', 'U+200B', 'U+FEFF'):
                    continue            # every code point on one field, three of them on the others
                with self.subTest(field=field, char=label):
                    response = self.v3(**{field: f'safe{char}txt.exe'})
                    self.assertEqual(response.status_code, 422)
                    body = response.get_json()
                    self.assertEqual(body.get('field'), field)
                    self.assertIn('invisible or direction-changing character', json.dumps(body))
                    self.assertNotIn(char, response.get_data(as_text=True))

    def test_v3_still_takes_lrm_and_rlm(self):
        response = self.v3(service='fix-cigen04-rtl-\u05e9\u05dc\u05d5\u05dd\u200f(x)\u200e')
        self.assertEqual(response.status_code, 201, response.get_json())

    def test_v3_refuses_a_secret_shaped_name(self):
        for field in ('test_title', 'service', 'environment'):
            with self.subTest(field=field):
                response = self.v3(**{field: SECRETS['our token']})
                self.assertEqual(response.status_code, 422)
                self.assertEqual(response.get_json().get('field'), field)
                self.assertNotIn(SECRETS['our token'], response.get_data(as_text=True))

    def test_v3_still_takes_a_clean_import(self):
        response = self.v3(service='fix-cigen04-clean')
        self.assertEqual(response.status_code, 201, response.get_json())

    def test_every_import_path_ends_at_the_same_check(self):
        from services.import_service import ImportService, ScanValidationError
        for name, value in (('service', 'a\u0085b'), ('test_title', 'a b'), ('environment_name', 'a b'),
                            ('service', SECRETS['github']), ('service', 'a\u202eb'), ('test_title', 'a\u200bb'),
                            ('environment_name', 'a\u2066b'), ('product_name', 'a\ufeffb'),
                            ('product_type_name', 'a\u2060b')):
            kwargs = dict(product_name='contoso-anomaly-engine', project_name='contoso-anomaly-engine',
                          environment_name='main', scan_type='Trivy Scan', file_obj=io.BytesIO(b'{}'),
                          filename='trivy.json', product_type_name='contoso')
            kwargs[name] = value
            with self.subTest(field=name, value=value[:8]):
                with self.assertRaises(ScanValidationError):
                    ImportService(self.db.session).import_scan(**kwargs)


class PlantedStreamTest(AgentCase):
    """An old stream whose name already holds a line end or an invisible character (stored before the imports refused
    it) is not offered."""

    @classmethod
    def seed_data(cls):
        from datetime import datetime
        from tests.test_cigen_03_service import Seeder
        super().seed_data()
        s = Seeder(cls.db)
        cls.planted = s.environment(cls.engine, 'planted')
        trivy = s.tool('Trivy Scan')
        s.upload(cls.planted, trivy, title='Trivy Scan', service='api\u0085evil:\u0085  x: |\u0085    z',
                 when=datetime(2026, 9, 30, 12))
        s.upload(cls.planted, trivy, title='Trivy Scan', service=SECRETS['our token'], when=datetime(2026, 9, 29, 12))
        s.upload(cls.planted, trivy, title='Trivy Scan', service='safe\u202etxt.exe\u200b', when=datetime(2026, 10, 1, 12))
        s.upload(cls.planted, trivy, title='Trivy Scan', service='planted-ok', when=datetime(2026, 9, 1, 12))
        cls.db.session.commit()

    def test_the_streams_the_wizard_lists_leave_them_out(self):
        scanner = svc.builtin_choice('Trivy Scan')
        streams = svc.streams_for(self.db.session, self.planted.id, scanner)
        self.assertEqual([s.service for s in streams], ['planted-ok'])

    def test_nothing_typed_continues_the_newest_clean_stream_and_the_file_is_clean(self):
        response = self.agent(**self.selection(environment='planted'))
        self.assertEqual(response.status_code, 200)
        text = response.get_data(as_text=True)
        self.assertNotIn('\u0085', text)
        self.assertNotIn('\u202e', text)
        self.assertNotIn(SECRETS['our token'], text)
        self.assertEqual(facts(text)['service'], 'planted-ok')

    def test_typing_the_planted_name_is_a_sentence_at_the_field(self):
        page = self.get('admin', **self.selection(environment='planted', service='api\u0085evil'))
        self.assertEqual(page.status_code, 200)
        self.assertIn('may not contain a line break or another control character', page.get_data(as_text=True))
        self.assertEqual(self.agent(**self.selection(environment='planted', service='api\u0085evil')).status_code, 302)

    def test_typing_an_invisible_character_is_a_sentence_at_the_field(self):
        page = self.get('admin', **self.selection(environment='planted', service='safe\u202etxt.exe'))
        self.assertEqual(page.status_code, 200)
        self.assertIn('may not contain an invisible or direction-changing character', page.get_data(as_text=True))
        self.assertEqual(self.agent(**self.selection(environment='planted', service='safe\u202etxt.exe')).status_code,
                         302)


class HiddenProjectTest(AgentCase):
    """F2: the hidden project reads like a free name in every step, and the person who may see it still gets the
    explanation."""

    def build(self, role, **overrides):
        return svc.build(self.db.session, self.users[role], self.selection(**overrides))

    def test_the_build_result_of_a_hidden_project_equals_that_of_a_free_name(self):
        hidden = self.build('dev', project='shop-web')
        free = self.build('dev', project='shop-web-zzz')
        for result in (hidden, free):
            self.assertEqual((result.project_exists, result.project_id, result.environment_exists,
                              result.environment_id, result.streams), (False, None, False, None, []))
        self.assertEqual([e.field for e in hidden.errors], [e.field for e in free.errors])
        self.assertEqual(hidden.ok, free.ok)
        self.assertEqual(self.agent('dev', **self.selection(project='shop-web')).status_code, 200)

    def test_a_project_the_person_can_see_in_another_product_is_still_explained(self):
        result = self.build('admin', project='shop-web')
        self.assertIn('another Product', ' '.join(e.message for e in result.errors))
        self.assertEqual(self.agent('admin', **self.selection(project='shop-web')).status_code, 302)


class ServiceTagTest(AgentCase):
    """F4: the route keeps the file when path C cannot be written."""

    def setUp(self):
        super().setUp()
        from unittest.mock import patch
        from services import manual_scan_service as ms
        from tests.test_cigen_04_wizard import SCM_URI
        self.set_setting('MANUAL_SCAN_ENABLED', 'true')
        patcher = patch.object(ms, 'resolve_scm_target', return_value={
            'uri': SCM_URI, 'host': 'gitlab.example.com', 'project_path': 'secops/demo-service', 'connection_id': None})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_file_carries_path_c_with_a_gate_sentence_and_the_other_paths(self):
        self.set_setting('MANUAL_SCAN_SERVICE_TAG', 'güvenlik')
        text = self.agent('admin', **self.scan_selection()).get_data(as_text=True)
        section = text[text.index('## Path C'):text.index('## After the first run')]
        self.assertIn('- `platform_names`: ', section)
        self.assertNotIn('güvenlik', section)
        self.assertNotIn('/api/v3/scans/', section)
        self.assertIn('## Path B', text)

    def test_a_plain_tag_keeps_the_open_path(self):
        self.set_setting('MANUAL_SCAN_SERVICE_TAG', 'guvenlik-tarama')
        text = self.agent('admin', **self.scan_selection()).get_data(as_text=True)
        self.assertNotIn('platform_names', text)


if __name__ == '__main__':
    unittest.main()
