"""AIR-08 part 1: the open-licensed Semgrep rules carried by the scan-runner image.

What is bundled, as the repository holds it (scan-runner/rules/), must match the one manifest
(scan-runner/rules/bundled-rules.json) and the pins in scan-runner/update-bundled-rules.py:
- only MIT sets, each with its LICENSE and a SOURCE naming repository and commit;
- rule files only: no upstream test fixtures, no `rules-audit/`, none of the excluded files or rules;
- the counts, languages and content version in the manifest are the files' own;
- no join-mode rule (Semgrep 1.178 crashes on one and the whole scan fails);
- the Dockerfile copies them and checks them offline at build.
The rules themselves were run on the upstream fixtures with semgrep 1.178.0 and no network (internal plan
/air-08-bundled-semgrep-rules.md, "Parça 1").
"""
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / 'scan-runner'
BUNDLED = RUNNER / 'rules' / 'bundled'
MANIFEST = json.loads((RUNNER / 'rules' / 'bundled-rules.json').read_text())


def _script():
    spec = importlib.util.spec_from_file_location('update_bundled_rules', RUNNER / 'update-bundled-rules.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rule_files(set_name):
    return sorted(str(p.relative_to(BUNDLED / set_name)) for p in (BUNDLED / set_name).rglob('*')
                  if p.is_file() and p.name not in ('LICENSE', 'SOURCE'))


class BundledRulesTest(unittest.TestCase):

    def test_the_manifest_is_the_script_s_pins(self):
        script = _script()
        self.assertEqual(MANIFEST['path'], script.IMAGE_PATH)
        pins = ('name', 'repository', 'commit', 'sha256', 'license')
        self.assertEqual([tuple(s[k] for k in pins) for s in MANIFEST['sets']],
                         [tuple(s[k] for k in pins) for s in script.SETS])
        self.assertEqual({p.name for p in BUNDLED.iterdir() if p.is_dir()}, {s['name'] for s in MANIFEST['sets']})

    def test_only_mit_sets_each_with_its_license_and_source(self):
        for entry in MANIFEST['sets']:
            with self.subTest(entry['name']):
                self.assertEqual(entry['license'], 'MIT')
                license_text = (BUNDLED / entry['name'] / 'LICENSE').read_text()
                self.assertTrue(license_text.startswith('MIT License'))
                self.assertIn('Permission is hereby granted, free of charge', license_text)
                source = (BUNDLED / entry['name'] / 'SOURCE').read_text()
                self.assertIn(f"Repository: {entry['repository']}", source)
                self.assertIn(f"Commit: {entry['commit']}", source)
        self.assertIn("'Copyright (c) 2020 Semgrep'", (BUNDLED / 'elttam' / 'SOURCE').read_text())
        notice = (BUNDLED / 'NOTICE').read_text()
        for entry in MANIFEST['sets']:
            self.assertIn(f"{entry['repository']} @ {entry['commit']} (MIT)", notice)

    def test_rule_files_only_and_nothing_excluded(self):
        for entry in MANIFEST['sets']:
            files = _rule_files(entry['name'])
            with self.subTest(entry['name']):
                self.assertTrue(files)
                self.assertTrue(all(f.endswith(('.yaml', '.yml')) for f in files), 'a test fixture was copied')
                self.assertFalse([f for f in files if f.endswith(('.test.yaml', '.test.yml'))])
                self.assertTrue(all(any(f.startswith(p) for p in entry['include']) for f in files))
                self.assertFalse([f for f in files if f.startswith('rules-audit/')])
                self.assertFalse(set(entry['excluded_files']) & set(files))
                ids = {rule['id'] for f in files
                       for rule in yaml.safe_load((BUNDLED / entry['name'] / f).read_text())['rules']}
                self.assertFalse(set(entry['excluded_rules']) & ids)

    def test_no_join_mode_rule(self):
        """Semgrep 1.178 crashes on elttam's join rule and the whole scan fails; a new one must be excluded too."""
        for path in BUNDLED.rglob('*.y*ml'):
            for rule in yaml.safe_load(path.read_text())['rules']:
                with self.subTest(rule['id']):
                    self.assertNotEqual(rule.get('mode'), 'join')

    def test_the_manifest_counts_are_the_files(self):
        total_rules, languages = 0, set()
        for entry in MANIFEST['sets']:
            files = _rule_files(entry['name'])
            rules = [rule for f in files for rule in yaml.safe_load((BUNDLED / entry['name'] / f).read_text())['rules']]
            langs = {language for rule in rules for language in rule.get('languages', [])}
            with self.subTest(entry['name']):
                self.assertEqual((entry['files'], entry['rules'], entry['languages']),
                                 (len(files), len(rules), sorted(langs)))
            total_rules += len(rules)
            languages |= langs
        self.assertEqual((MANIFEST['rules'], MANIFEST['languages']), (total_rules, sorted(languages)))
        self.assertEqual(MANIFEST['files'], sum(e['files'] for e in MANIFEST['sets']))
        self.assertEqual(MANIFEST['version'], _script()._content_version())

    def test_the_dockerfile_copies_them_and_checks_them_offline(self):
        dockerfile = (RUNNER / 'Dockerfile').read_text()
        self.assertIn('COPY rules/bundled/ /opt/scan-runner/rules/bundled/', dockerfile)
        self.assertIn('COPY rules/bundled-rules.json /opt/scan-runner/rules/bundled-rules.json', dockerfile)
        check = dockerfile[dockerfile.index('semgrep scan --metrics off'):]
        self.assertIn('--strict', check.split('\n', 2)[0] + check.split('\n', 2)[1])
        self.assertIn('--config /opt/scan-runner/rules/bundled', check)
        self.assertNotIn('semgrep --validate', dockerfile.replace('Not `semgrep --validate`', ''))
        self.assertLess(dockerfile.index('semgrep scan --metrics off'), dockerfile.index('USER 65532'))
        self.assertIn('chmod -R a=rX /opt/scan-runner/rules', dockerfile)



class SemgrepRulesDocumentTest(unittest.TestCase):
    """docs/semgrep-rules.md (AIR-08 part 3) says what the manifest says, and names every licensed source."""

    DOC = (ROOT / 'docs' / 'semgrep-rules.md').read_text()

    def test_it_describes_the_bundled_sets_as_the_manifest_does(self):
        self.assertIn(f"{MANIFEST['rules']} rules", self.DOC)
        self.assertIn(MANIFEST['path'], self.DOC)
        for entry in MANIFEST['sets']:
            with self.subTest(entry['name']):
                self.assertIn(entry['repository'], self.DOC)
                self.assertIn(f"`{entry['commit']}`", self.DOC)
                self.assertRegex(self.DOC, rf"\| {entry['name']} \|.*\| {entry['rules']} \|")
                for excluded in entry['excluded_files'] + entry['excluded_rules']:
                    self.assertIn(excluded.rsplit('/', 1)[-1], self.DOC)

    def test_it_points_to_every_licensed_source_with_its_license(self):
        for where, license_name in (
                ('https://gitlab.com/gitlab-org/security-products/sast-rules/-/tree/main/rules/lgpl', 'LGPL-3.0'),
                ('https://github.com/trailofbits/semgrep-rules', 'AGPL-3.0'),
                ('https://github.com/semgrep/semgrep-rules', 'Semgrep Rules License v1.0')):
            with self.subTest(where):
                row = next(line for line in self.DOC.splitlines() if where in line)
                self.assertIn(license_name, row)
        self.assertIn('MANUAL_SCAN_SEMGREP_RULES_VOLUME', self.DOC)
        self.assertIn('--strict', self.DOC)

    def test_every_pointer_to_it_has_a_document_behind_it(self):
        pointers = [path for path in (ROOT / 'services' / 'scan_readiness_service.py',
                                      ROOT / 'services' / 'setting_registry.py',
                                      ROOT / 'templates' / 'settings.html',
                                      ROOT / 'docs' / 'manual-scan-runner-runbook.md',
                                      RUNNER / 'README.md')
                    if 'docs/semgrep-rules.md' in path.read_text()]
        self.assertEqual(len(pointers), 5)
        self.assertTrue((ROOT / 'docs' / 'semgrep-rules.md').is_file())


if __name__ == '__main__':
    unittest.main()
