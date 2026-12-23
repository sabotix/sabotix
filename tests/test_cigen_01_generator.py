"""CIGEN-01: the upload script generator.

Golden files pin every recipe's output (tests/fixtures/cigen/README.md); the rest runs the generated scripts with a
fake curl and fake scanners on PATH and checks what they would have sent: each field byte for byte through
`--form-string`, no command run from a field value, a failed scanner never uploaded, the new-stream check, the
gosec path rewrite. No database and no server; the real round trip is test_cigen_01_real_curl.py.
"""
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ci_generator as gen
from services import ci_recipes
from services.ci_generator import GeneratorError, Identity, generate
from tests.cigen_support import DASH, Sandbox, form_strings

GOLDEN_DIR = Path(__file__).resolve().parent / 'fixtures' / 'cigen'
UPDATE = os.environ.get('CIGEN_UPDATE_GOLDEN') == '1'
BASE_URL = 'https://secops.example.com'
SITE = 'Example Site'

#: D9: production's scanners first (Trivy 5257 imports in 90 days, Dependency-Check 3568, Fortify 68, Semgrep 5 + 2),
#: then the rest in catalog order.
PRIORITY = ('Trivy Scan', 'Dependency Check Scan', 'Fortify Scan', 'Semgrep')
PARAMS = {'url': 'https://app.example.com'}


def golden_order():
    rest = [name for name in ci_recipes.RECIPES if name not in PRIORITY]
    return [ci_recipes.RECIPES[name] for name in PRIORITY + tuple(rest)] + [ci_recipes.SARIF_RECIPE,
                                                                             ci_recipes.custom_recipe('Acme Scanner')]


def identity_for(scanner):
    return Identity(product_name='contoso', project_name='contoso-anomaly-engine', environment='Tag Release',
                    test_title=f'{scanner} CI', service='anomaly-engine')


def golden_cases():
    for recipe in golden_order():
        for target in (gen.SHELL, gen.CURL):     # CI targets: tests/test_cigen_02_pipelines.py
            for mode in recipe.modes:
                if target == gen.CURL and mode != ci_recipes.UPLOAD:
                    continue
                name = f'{gen._slug(recipe.scanner)}.{target}.{mode}.txt'
                yield recipe, target, mode, name


def render(recipe, target, mode, **kw):
    kw.setdefault('identity', identity_for(recipe.scanner))
    kw.setdefault('params', PARAMS)
    return generate(recipe, target=target, mode=mode, dashboard_url=BASE_URL, site_name=SITE, overrides={}, **kw)


class GoldenTest(unittest.TestCase):

    def test_every_recipe_target_and_mode_matches_its_golden(self):
        seen = set()
        for recipe, target, mode, name in golden_cases():
            seen.add(name)
            with self.subTest(name):
                text = render(recipe, target, mode).text
                path = GOLDEN_DIR / name
                if UPDATE:
                    path.write_text(text)
                self.assertTrue(path.exists(), f'{name} is missing; run with CIGEN_UPDATE_GOLDEN=1 and review it')
                self.assertEqual(text, path.read_text())
        on_disk = {p.name for p in GOLDEN_DIR.glob('*.shell.*.txt')} | {p.name for p in GOLDEN_DIR.glob('*.curl.*.txt')}
        self.assertEqual(on_disk - seen, set(), 'golden files no recipe produces')

    def test_no_golden_carries_a_token(self):
        for path in sorted(GOLDEN_DIR.glob('*.txt')):
            text = path.read_text()
            with self.subTest(path.name):
                # The only header is the printf template; no literal after "Token ", "Bearer " or X-API-Key.
                self.assertEqual(re.findall(r'Token (?!%s)\S+', text), [])
                self.assertNotRegex(text, r'Bearer\s+\S')
                self.assertNotIn('X-API-Key', text)
                self.assertNotRegex(text, r'sec_live_[0-9a-f]')
                self.assertNotIn(os.environ.get('API_KEY', 'test-secret-token'), text)

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_every_shell_and_curl_golden_is_valid_posix_sh(self):
        for path in sorted(GOLDEN_DIR.glob('*.txt')):
            if not path.name.split('.')[-3] in ('shell', 'curl'):
                continue
            with self.subTest(path.name):
                result = subprocess.run([DASH, '-n', str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(path.read_text().startswith('#!/bin/sh') or '.curl.' in path.name)

    def test_goldens_have_a_readme(self):
        self.assertTrue((GOLDEN_DIR / 'README.md').exists())


NASTY = {
    'product_name': "it's \"quoted\" $(touch pwned-product) `touch pwned-tick` ${{ x }}",
    'project_name': '@/etc/passwd',
    'environment': '<file;type=text/html',
    'test_title': 'Güvenlik taraması; İşçi ğüşıöç  two  spaces',
    'service': "svc'; touch pwned-svc; echo '",
}


class QuotingTest(unittest.TestCase):

    def setUp(self):
        self.box = Sandbox(scanners=('trivy',))

    def tearDown(self):
        self.box.cleanup()

    def _report(self, name='trivy.json', body='{"SchemaVersion": 2, "Results": []}'):
        with open(os.path.join(self.box.work, name), 'w') as f:
            f.write(body)

    def test_shell_upload_sends_every_value_byte_for_byte_and_runs_nothing(self):
        self._report()
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload', identity=Identity(**NASTY)).text
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true'})
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        sent = form_strings(call['argv'])
        for name, value in NASTY.items():
            self.assertIn(f'{name}={value}', sent)
        self.assertEqual(os.listdir(self.box.work), ['trivy.json'], 'a field value ran as a command')
        self.assertEqual(call['stdin'], 'Authorization: Token tok\n')
        self.assertNotIn('tok', ' '.join(call['argv']), 'the token is not on the command line')

    def test_curl_command_sends_every_value_byte_for_byte(self):
        self._report()
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.CURL, 'upload', identity=Identity(**NASTY)).text
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_BUILD_ID': '12', 'SECOPS_COMMIT': 'abc1234'})
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        sent = form_strings(call['argv'])
        for name, value in NASTY.items():
            self.assertIn(f'{name}={value}', sent)
        self.assertIn('build_id=12', sent)
        self.assertIn('commit_hash=abc1234', sent)
        self.assertNotIn('branch_tag=', ' '.join(sent), 'an unset optional variable sends nothing')
        self.assertEqual(call['argv'][-1], f'{BASE_URL}/api/v3/import-scan/')
        self.assertEqual(os.listdir(self.box.work), ['trivy.json'])

    def test_optional_values_with_spaces_and_globs_stay_one_value(self):
        self._report()
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').text
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true',
                                       'SECOPS_BRANCH': 'feature/a b*', 'SECOPS_BUILD_ID': '7'})
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(self.box.curl_calls()[0]['argv'])
        self.assertIn('branch_tag=feature/a b*', sent)
        self.assertIn('build_id=7', sent)

    def test_the_report_is_the_only_dash_f_value(self):
        """Besides the report, only a scan's visited-URL list is uploaded (DAST-03), and only when it exists."""
        for recipe, target, mode, name in golden_cases():
            text = render(recipe, target, mode).text
            with self.subTest(name):
                code = '\n'.join(line for line in text.splitlines() if not line.startswith('#'))
                visits = ['"visited_urls=@${VISITS}";'] if recipe.visits_file and target != gen.CURL else []
                self.assertEqual(re.findall(r'-F (\S+)', code), ["'file=@" + recipe.report + "'"]
                                 if target == gen.CURL else visits + ['"file=@${REPORT}"'])
                if visits:
                    self.assertIn('if [ -f "$VISITS" ]; then set -- "$@" -F "visited_urls=@${VISITS}"; fi', code)

    def test_refusals(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for field_name in gen.IDENTITY_FIELDS:
            for bad in ('line\nbreak', 'carriage\rreturn', 'nul\x00', '   '):
                with self.subTest(field=field_name, value=bad):
                    ident = identity_for('x').__dict__ | {field_name: bad}
                    with self.assertRaises(GeneratorError):
                        render(trivy, gen.SHELL, 'upload', identity=Identity(**ident))
        cases = [
            dict(params={'target': '--config=/etc/x'}),
            dict(params={'scope': 'vuln,rce'}),
            dict(report='a;type=text/html'),
            dict(report='a,b.json'),
            dict(report='a$CI_JOB_TOKEN.json'),   # GitLab expands $ in artifacts: paths
            dict(report='-rf'),
            dict(minimum_severity='severe'),
        ]
        for kw in cases:
            with self.subTest(kw):
                with self.assertRaises(GeneratorError):
                    render(trivy, gen.SHELL, 'upload', **kw)
        with self.assertRaises(GeneratorError):
            render(ci_recipes.RECIPES['ZAP Scan'], gen.SHELL, 'full', params={})
        with self.assertRaises(GeneratorError):
            render(ci_recipes.RECIPES['ZAP Scan'], gen.SHELL, 'full', params={'url': 'javascript:alert(1)'})
        with self.assertRaises(GeneratorError):
            render(trivy, gen.CURL, 'full')
        with self.assertRaises(GeneratorError):
            render(ci_recipes.RECIPES['Fortify Scan'], gen.SHELL, 'full')
        for url in ('https://x.example/$(id)', 'https://x.example/"', 'ftp://x', 'https://x.example/a b',
                    'https://[::1]/'):
            with self.subTest(url=url):
                with self.assertRaises(GeneratorError):
                    generate(trivy, identity=identity_for('x'), dashboard_url=url, site_name=SITE, overrides={})

    def test_site_name_cannot_break_a_comment_line(self):
        text = generate(ci_recipes.RECIPES['Trivy Scan'], identity=identity_for('x'), dashboard_url=BASE_URL,
                        site_name='Evil\nrm -rf /', overrides={}).text
        self.assertIn('# Generated by the Evil rm -rf / CI generator', text)
        self.assertNotIn('\nrm -rf', text)


class CloseAndGateTest(unittest.TestCase):

    def setUp(self):
        self.box = Sandbox()

    def tearDown(self):
        self.box.cleanup()

    def test_close_old_findings_follows_the_catalog(self):
        self.assertTrue(render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').close_old_findings)
        for name in ('Nuclei Scan', 'Trufflehog Scan', 'Burp Scan'):
            with self.subTest(name):
                out = render(ci_recipes.RECIPES[name], gen.SHELL, 'upload')
                self.assertFalse(out.close_old_findings)
                self.assertIn("'close_old_findings=false'", out.text)
                self.assertNotIn('preflight', out.text)
                forced = render(ci_recipes.RECIPES[name], gen.SHELL, 'upload', close_old_findings=True)
                self.assertFalse(forced.close_old_findings)
                self.assertTrue(any('never closes' in w for w in forced.warnings))
        gitleaks = render(ci_recipes.RECIPES['Gitleaks Scan'], gen.SHELL, 'upload')
        self.assertTrue(any('clean run closes nothing' in w for w in gitleaks.warnings))
        custom = render(ci_recipes.custom_recipe('Acme Scanner'), gen.SHELL, 'upload')
        self.assertFalse(custom.close_old_findings)
        sarif = render(ci_recipes.SARIF_RECIPE, gen.SHELL, 'upload')
        self.assertTrue(sarif.close_old_findings)
        self.assertNotIn('/preflight/', sarif.text)
        self.assertTrue(any('cannot be preflighted' in w for w in sarif.warnings))
        opted_out = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload', close_old_findings=False)
        self.assertNotIn('/preflight/', opted_out.text)

    def test_a_new_stream_stops_before_the_upload(self):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').text
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'FAKE_PREFLIGHT': '{"would_create": {"stream": true}}'})
        self.assertEqual(result.returncode, 1)
        self.assertIn('would start a new stream', result.stderr)
        calls = self.box.curl_calls()
        self.assertEqual([c['argv'][-1] for c in calls], [f'{BASE_URL}/api/v3/import-scan/preflight/'])
        self.assertNotIn('file_path', calls[0])

        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'FAKE_PREFLIGHT': '{"would_create": {"stream": false}}'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.box.curl_calls()[-1]['argv'][-1], f'{BASE_URL}/api/v3/import-scan/')

    def test_the_preflight_answer_is_read_without_jq_and_an_unreadable_one_stops(self):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').text
        pretty = '{\n  "stream": {"test_title": "x"},\n  "would_create": {\n    "project": false,\n    "stream": false\n  }\n}'
        cases = [(pretty, 0, None), ('{"would_create": {"stream": true, "project": false}}', 1, 'new stream'),
                 ('<html>proxy error</html>', 1, 'could not be read'), ('{"would_create": {}}', 1, 'could not be read')]
        for body, code, message in cases:
            with self.subTest(body=body):
                result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'FAKE_PREFLIGHT': body,
                                               'PATH': self.box.bin + ':/usr/bin:/bin'})
                self.assertEqual(result.returncode, code, result.stderr)
                if message:
                    self.assertIn(message, result.stderr)

    def test_new_stream_true_skips_the_preflight(self):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').text
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true',
                                       'SECOPS_URL': 'http://127.0.0.1:9/'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([c['argv'][-1] for c in self.box.curl_calls()], ['http://127.0.0.1:9/api/v3/import-scan/'])

    def test_without_a_token_nothing_is_sent(self):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').text
        result = self.box.run(script, {'SECOPS_NEW_STREAM': 'true'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Set SECOPS_API_TOKEN', result.stderr)
        self.assertEqual(self.box.curl_calls(), [])

    def test_a_refused_upload_fails_the_script_and_shows_why(self):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').text
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true', 'FAKE_CURL_RC': '22',
                                       'FAKE_IMPORT': '{"detail": "Product does not exist"}'})
        self.assertEqual(result.returncode, 1)
        self.assertIn('Product does not exist', result.stderr)

    #: What an installation without a valid licence answers a machine (services/licence_gate.machine_body), as Flask
    #: writes it (compact, keys sorted).
    LICENCE_BODY = ('{"error":"licence_not_valid","message":"The licence of this installation has expired. Ask an '
                    'administrator to install a renewed one.","reason":"expired"}\n')

    def _licence_run(self, env, **render_kw):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        render_kw.setdefault('licence_aware', True)
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload', **render_kw).text
        return self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'FAKE_CURL_RC': '22', **env})

    def test_a_licence_refusal_prints_its_reason_and_message_and_fails(self):
        """PROD-05-C2: a 403 `licence_not_valid` says in the pipeline log why the upload was refused."""
        result = self._licence_run({'SECOPS_NEW_STREAM': 'true', 'FAKE_IMPORT': self.LICENCE_BODY})
        self.assertEqual(result.returncode, 1)
        self.assertIn('The dashboard refused the upload: this installation has no valid licence (expired). '
                      'The licence of this installation has expired. Ask an administrator to install a renewed one.',
                      result.stderr)
        self.assertIn('The upload was refused; see the message above.', result.stderr)
        self.assertEqual(len(self.box.curl_calls()), 1)

    def test_a_licence_refusal_of_the_preflight_stops_before_the_upload(self):
        result = self._licence_run({'FAKE_PREFLIGHT': self.LICENCE_BODY})
        self.assertEqual(result.returncode, 1)
        self.assertIn('this installation has no valid licence (expired). The licence of this installation has expired.',
                      result.stderr)
        self.assertIn('The preflight refused these fields; nothing was uploaded.', result.stderr)
        self.assertEqual([c['argv'][-1] for c in self.box.curl_calls()], [f'{BASE_URL}/api/v3/import-scan/preflight/'])

    def test_a_pretty_printed_licence_body_reads_the_same(self):
        body = json.dumps(json.loads(self.LICENCE_BODY), indent=2, sort_keys=True)
        result = self._licence_run({'SECOPS_NEW_STREAM': 'true', 'FAKE_IMPORT': body})
        self.assertEqual(result.returncode, 1)
        self.assertIn('no valid licence (expired). The licence of this installation has expired.', result.stderr)

    def test_a_licence_body_without_a_message_still_names_the_reason(self):
        result = self._licence_run({'SECOPS_NEW_STREAM': 'true',
                                    'FAKE_IMPORT': '{"error": "licence_not_valid", "reason": "not_installed"}'})
        self.assertEqual(result.returncode, 1)
        self.assertIn('The dashboard refused the upload: this installation has no valid licence (not_installed).\n',
                      result.stderr)

    def test_other_refusals_print_nothing_more(self):
        result = self._licence_run({'SECOPS_NEW_STREAM': 'true', 'FAKE_IMPORT': '{"detail": "Product does not exist"}'})
        self.assertEqual(result.returncode, 1)
        self.assertNotIn('licence', result.stderr)
        self.assertIn('Product does not exist', result.stderr)

    def test_the_body_is_printed_and_never_run(self):
        """The message is printed through `printf '%s'` and cut to printable characters: a command substitution, a
        backtick, a backslash sequence or an escape code in it does nothing."""
        pwned = os.path.join(self.box.work, 'pwned')
        message = f'$(touch {pwned}) `touch {pwned}` \\n \x1b[31mred'
        body = '{"error": "licence_not_valid", "reason": "expired$(id)", "message": "' + message + '"}'
        result = self._licence_run({'SECOPS_NEW_STREAM': 'true', 'FAKE_IMPORT': body})
        self.assertEqual(result.returncode, 1)
        self.assertFalse(os.path.exists(pwned))
        line = next(l for l in result.stderr.splitlines() if l.startswith('The dashboard refused the upload'))
        self.assertIn('(expiredid).', line)                   # the reason keeps [a-z_] only
        self.assertIn(f'$(touch {pwned}) `touch {pwned}` \\n [31mred', line)   # text, not code; the escape byte is gone
        self.assertNotIn('\x1b', line)

    def test_every_ci_target_carries_the_refusal_line(self):
        recipe = ci_recipes.RECIPES['Trivy Scan']
        for target in (gen.SHELL,) + gen.CI_TARGETS:
            with self.subTest(target):
                text = render(recipe, target, 'full', licence_aware=True).text
                self.assertEqual(text.count('secops_refusal() {'), 1)
                self.assertIn('secops_refusal "$response"', text)
                self.assertIn('secops_refusal "$preflight"', text)
        # The curl target is one command with no failure handler of its own: curl's --fail-with-body prints the body.
        self.assertNotIn('secops_refusal', render(recipe, gen.CURL, 'upload', licence_aware=True).text)

    def test_the_refusal_lines_are_the_only_difference_and_the_flag_decides_the_default(self):
        """PROD-05-C2 is behind SECOPS_LICENCE_REQUIRED: unset, the output is what it always was (the goldens)."""
        from unittest import mock
        from services import licence_service
        recipe = ci_recipes.RECIPES['Trivy Scan']
        for target in (gen.SHELL,) + gen.CI_TARGETS:
            with self.subTest(target):
                plain = render(recipe, target, 'full', licence_aware=False).text
                aware = render(recipe, target, 'full', licence_aware=True).text
                self.assertNotIn('secops_refusal', plain)
                self.assertNotIn('licence_not_valid', plain)
                kept = [line for line in aware.split('\n') if 'secops_refusal "$' not in line]
                start = next(i for i, line in enumerate(kept) if line.strip() == 'secops_refusal() {')
                end = next(i for i in range(start, len(kept)) if kept[i].strip() == '}')
                self.assertEqual('\n'.join(kept[:start] + kept[end + 1:]), plain)
                with mock.patch.dict(os.environ, {licence_service.REQUIRED_ENV: 'true'}):
                    self.assertEqual(render(recipe, target, 'full').text, aware)
                with mock.patch.dict(os.environ):
                    os.environ.pop(licence_service.REQUIRED_ENV, None)
                    self.assertEqual(render(recipe, target, 'full').text, plain)

    def test_a_missing_report_is_not_uploaded(self):
        script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload').text
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true'})
        self.assertEqual(result.returncode, 1)
        self.assertIn('not found', result.stderr)
        self.assertEqual(self.box.curl_calls(), [])


class FullModeTest(unittest.TestCase):

    def _box(self, scanner):
        box = Sandbox(scanners=(scanner,))
        self.addCleanup(box.cleanup)
        return box, None

    def _run(self, box, recipe, report_body, rc, **env):
        """Run the recipe's full script; the fake scanner writes `report_body` (None: writes no file)."""
        report = ''
        if report_body is not None:
            report = os.path.join(box.root, 'fixture')
            with open(report, 'w') as f:
                f.write(report_body)
        script = render(recipe, gen.SHELL, 'full').text
        return box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true',
                                'FAKE_REPORT': report, 'FAKE_RC': str(rc), **env})

    def test_a_clean_or_findings_exit_uploads_any_other_does_not(self):
        cases = [('Trivy Scan', 'trivy', 0, True), ('Trivy Scan', 'trivy', 1, False),
                 ('Gitleaks Scan', 'gitleaks', 1, True), ('Gitleaks Scan', 'gitleaks', 2, False),
                 ('OSV Scan', 'osv-scanner', 1, True), ('OSV Scan', 'osv-scanner', 128, False)]
        for scanner, binary, rc, uploads in cases:
            with self.subTest(scanner=scanner, rc=rc):
                box, _ = self._box(binary)
                result = self._run(box, ci_recipes.RECIPES[scanner], '{"k": 1}', rc)
                calls = box.curl_calls()
                if uploads:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0]['file'], '{"k": 1}')
                else:
                    self.assertEqual(result.returncode, rc)
                    self.assertIn(f'failed (exit {rc}); nothing was uploaded', result.stderr)
                    self.assertEqual(calls, [])

    def test_the_scanner_gets_the_recipe_command(self):
        box, _ = self._box('trivy')
        result = self._run(box, ci_recipes.RECIPES['Trivy Scan'], '{}', 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(box.scanner_calls(), [['fs', '--scanners', 'vuln,secret', '--list-all-pkgs', '--format', 'json',
                                                '--output', 'trivy.json', '.']])
        self.assertIn('scan_scope=vuln,secret', form_strings(box.curl_calls()[0]['argv']))

    def test_redirecting_scanners_write_the_report(self):
        box, _ = self._box('trufflehog')
        result = self._run(box, ci_recipes.RECIPES['Trufflehog Scan'], '{"SourceMetadata": {}}\n', 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(box.curl_calls()[0]['file'], '{"SourceMetadata": {}}\n')

    def test_a_clean_nuclei_run_uploads_an_empty_report(self):
        box, _ = self._box('nuclei')
        result = self._run(box, ci_recipes.RECIPES['Nuclei Scan'], None, 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(box.curl_calls()[0]['file'], '')

    def test_gosec_report_goes_up_as_written_and_the_checkout_is_sent_as_source_root(self):
        """IAV-11b: the script no longer rewrites the report with `sed`; the dashboard strips `source_root` (IAV-11)."""
        box, _ = self._box('gosec')
        work = os.path.realpath(box.work)
        report = json.dumps({'Issues': [{'file': f'{work}/cmd/main.go', 'details': f'see {work}/x'},
                                        {'file': '/elsewhere/lib.go'}],
                             'Golang errors': {f'{work}/pkg/a.go': []}})
        result = self._run(box, ci_recipes.RECIPES['Gosec Scanner'], report, 0, SECOPS_SOURCE_ROOT=work + '/')
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = box.curl_calls()
        self.assertEqual(call['file'], report, 'every path stays as gosec wrote it')
        self.assertIn(f'source_root={work}/', form_strings(call['argv']))
        self.assertEqual(sorted(os.listdir(box.work)), ['gosec.json'], 'no temporary rewritten copy')


class ImageTest(unittest.TestCase):

    def test_an_override_replaces_the_image_in_the_script(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        text = generate(trivy, identity=identity_for('x'), mode='full', dashboard_url=BASE_URL, site_name=SITE,
                        overrides={'Trivy Scan': 'mirror.example/trivy:0.74.0'}).text
        self.assertIn('Container image: mirror.example/trivy:0.74.0', text)
        self.assertNotIn(trivy.image, text)


if __name__ == '__main__':
    unittest.main()
