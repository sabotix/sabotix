"""SEMGREP-CLOSE-RULES-01: a Semgrep Run scan closes a finding only when the run had that finding's rule.

The production case (2026-12-22): a repository scanned with `p/default`, then with the bundled rules on the SAME commit;
every finding of a rule the bundled set does not contain was closed although nothing was fixed. The report's
`runs[].tool.driver.rules` lists every rule a run loaded (checked with Semgrep 1.177.0), and the rule ids below are the
ones that Semgrep writes for the Registry pack, the bundled folder and rules mounted from a ConfigMap.

Reports go through the callback (`ingest_report`), as a runner delivers them; the CI case goes through `ImportService`.
"""
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services.parsers.scan_meta import KEPT_OPEN_RULE_NOT_RUN
from services.semgrep_rule_scope import rule_key, rule_scope_of
from tests.manual_scan_test_utils import TRIVY_SHA
from tests.test_runscan_01_normal_stream import RunScanStreamBase

# p/default
MD5 = 'go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5'
EXEC = 'go.lang.security.audit.dangerous-exec-command.dangerous-exec-command'
REGISTRY_ROOT = 'yaml.kubernetes.security.run-as-non-root.run-as-non-root'
# the bundled rules
BUNDLED = 'opt.scan-runner.rules.bundled.'
SYMLINK = BUNDLED + 'elttam.rules.go.potential-symlink-takeover-with-os.executable'
BUNDLED_ROOT = BUNDLED + 'elttam.rules.yaml.kubernetes.security.run-as-non-root'
RAPTOR = BUNDLED + '0xdea.rules.c.raptor-double-free'
REGISTRY_RAPTOR = '0xdea.c.double-free.raptor-double-free'

DEFAULT_RULES = (MD5, EXEC, REGISTRY_ROOT)
BUNDLED_RULES = (SYMLINK, BUNDLED_ROOT, RAPTOR)


def sarif(rules, *results):
    """Semgrep's SARIF: `rules` is the list of loaded rules (None: the key is absent), `results` are (rule, path)."""
    driver = {'name': 'Semgrep OSS', 'semanticVersion': '1.177.0'}
    if rules is not None:
        driver['rules'] = [{'id': rule, 'name': rule} for rule in rules]
    return json.dumps({
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
        'runs': [{'tool': {'driver': driver}, 'invocations': [{'executionSuccessful': True}],
                  'results': [{'ruleId': rule, 'level': 'error', 'message': {'text': f'{rule} matched'},
                               'locations': [{'physicalLocation': {
                                   'artifactLocation': {'uri': path},
                                   'region': {'startLine': 10, 'snippet': {'text': 'requires login'}}}}]}
                              for rule, path in results]}],
    }).encode()


class SemgrepRunScanTest(RunScanStreamBase):

    def scan(self, payload, **snapshot):
        """One whole-repository Semgrep run on the same commit, delivered and imported."""
        job, task, raw = self.job('Semgrep')
        job.config_snapshot = {**job.config_snapshot, 'scanners': ['Semgrep'], **snapshot}
        db.session.commit()
        self.last_job_id = job.id
        return self.imported(self.deliver(job, task, raw, payload, exit_code=1))

    def kept(self, imported):
        return (imported.scan_metadata or {}).get(KEPT_OPEN_RULE_NOT_RUN)

    def test_another_rule_set_on_the_same_commit_closes_nothing_it_did_not_look_for(self):
        self.scan(sarif(DEFAULT_RULES, (MD5, 'a.go'), (EXEC, 'b.go')))
        second = self.scan(sarif(BUNDLED_RULES, (SYMLINK, 'c.go')))

        self.assertEqual((second.findings_new, second.findings_closed), (1, 0))
        self.assertIsNone(second.close_skip_reason)
        self.assertEqual(self.kept(second), 2)
        self.assertEqual(second.scan_metadata.get('tool_version'), '1.177.0')      # the report's own data is kept
        for path in ('a.go', 'b.go', 'c.go'):
            finding = self.finding(file_path=path)
            self.assertTrue(finding.active, path)
            self.assertIsNone(finding.mitigated, path)

    def test_a_fixed_finding_of_a_rule_the_run_had_closes(self):
        self.scan(sarif(DEFAULT_RULES, (MD5, 'a.go'), (EXEC, 'b.go')))
        second = self.scan(sarif(DEFAULT_RULES, (EXEC, 'b.go')))
        self.assertEqual(second.findings_closed, 1)
        self.assertIsNone(self.kept(second))
        self.assertFalse(self.finding(file_path='a.go').active)
        self.assertTrue(self.finding(file_path='b.go').active)

    def test_a_rule_in_both_sets_closes_and_the_other_one_stays(self):
        """Also in one file: the rule decides, not the path."""
        self.scan(sarif((MD5, EXEC), (MD5, 'a.go'), (EXEC, 'b.go')))
        second = self.scan(sarif((EXEC,) + BUNDLED_RULES))
        self.assertEqual((second.findings_closed, self.kept(second)), (1, 1))
        self.assertTrue(self.finding(file_path='a.go').active)
        self.assertFalse(self.finding(file_path='b.go').active)

    def test_a_report_without_rules_closes_nothing_and_says_why(self):
        self.scan(sarif(DEFAULT_RULES, (MD5, 'a.go')))
        for rules in ((), None):
            with self.subTest(rules=rules):
                imported = self.scan(sarif(rules), semgrep_exclude_rules=MD5)
                self.assertEqual(imported.findings_closed, 0)
                self.assertTrue((imported.close_skip_reason or '').startswith('no_rule_list: '),
                                imported.close_skip_reason)
                self.assertTrue(self.finding(file_path='a.go').active)

    def test_an_excluded_rules_finding_still_closes(self):
        self.scan(sarif(DEFAULT_RULES, (MD5, 'a.go'), (EXEC, 'b.go')))
        second = self.scan(sarif(BUNDLED_RULES), semgrep_exclude_rules=f'some.other.rule, {MD5}')
        self.assertEqual((second.findings_closed, self.kept(second)), (1, 1))
        self.assertFalse(self.finding(file_path='a.go').active)
        self.assertTrue(self.finding(file_path='b.go').active)

    def test_a_finding_without_a_readable_rule_id_stays_open(self):
        self.scan(sarif(DEFAULT_RULES, (MD5, 'a.go'), (EXEC, 'b.go')))
        self.finding(file_path='a.go').unique_id_from_tool = None
        self.finding(file_path='b.go').unique_id_from_tool = '5f2c24d7e0c1_0'          # a Semgrep fingerprint
        db.session.commit()
        second = self.scan(sarif(DEFAULT_RULES))
        self.assertEqual((second.findings_closed, self.kept(second)), (0, 2))

    def test_a_ci_upload_closes_as_before(self):
        from services.import_service import ImportService
        imported = None
        for build, report in ((1001, sarif(DEFAULT_RULES, (MD5, 'a.go'))), (2001, sarif(BUNDLED_RULES))):
            imported = ImportService(db.session).reimport_scan(
                product_name=self.project.name, project_name=self.environment.name,
                environment_name=self.environment.name, scan_type='Semgrep SARIF', file_obj=io.BytesIO(report),
                filename='semgrep.sarif', branch_tag='main', commit_hash=TRIVY_SHA, build_id=str(build),
                service='ci', test_title='Semgrep', close_old_findings=True)
        self.assertEqual(imported.findings_closed, 1)
        self.assertIsNone(self.kept(imported))
        self.assertFalse(self.finding(file_path='a.go').active)

    def test_the_scan_page_shows_how_many_stayed_open(self):
        self.scan(sarif(DEFAULT_RULES, (MD5, 'a.go'), (EXEC, 'b.go')))
        self.login('user-maintainer')
        page = self.client.get(f'/manual-scans/{self.last_job_id}').get_data(as_text=True)
        self.assertNotIn('data-kept-open-rules', page)
        self.scan(sarif(BUNDLED_RULES))                 # nothing new, reopened or closed: the line alone opens the card
        response = self.client.get(f'/manual-scans/{self.last_job_id}')
        self.assertEqual(response.status_code, 200)
        self.assertIn('2 findings kept open: this scan did not have their Semgrep rules',
                      response.get_data(as_text=True))


class RuleKeyTest(unittest.TestCase):

    def test_a_pack_the_runner_also_bundles_is_the_same_rule(self):
        self.assertEqual(rule_key(RAPTOR), rule_key(REGISTRY_RAPTOR))
        self.assertTrue(rule_scope_of(sarif((RAPTOR,))).covers(
            SimpleNamespace(unique_id_from_tool=f'{REGISTRY_RAPTOR}|src/a.c|10')))

    def test_a_shared_last_part_is_not_the_same_rule(self):
        self.assertNotEqual(rule_key(BUNDLED_ROOT), rule_key(REGISTRY_ROOT))

    def test_a_configmap_mounts_folder_is_not_part_of_the_rule(self):
        self.assertEqual(rule_key('rules.semgrep...2026_12_22_10_11_12.123456789.my-rule'), 'rules.semgrep.my-rule')
        self.assertEqual(rule_key('rules.semgrep.team.my-rule'), 'rules.semgrep.team.my-rule')

    def test_an_unreadable_report_names_no_rule(self):
        for payload in (b'', b'[]', b'{"runs": 3}', b'{"runs": [{"tool": {"driver": {"rules": [1, {"id": 2}, {}]}}}]}'):
            with self.subTest(payload=payload):
                self.assertTrue(rule_scope_of(payload, [MD5]).names_no_rule)

    def test_the_excluded_rules_are_the_ones_the_command_line_carries(self):
        job = SimpleNamespace(config_snapshot={'semgrep_exclude_rules': f'{MD5}, \n{EXEC},',
                                               'semgrep_ruleset': ms.SEMGREP_BUNDLED_RULES_PATH})
        self.assertEqual(k8s.semgrep_excluded_rules(job), [MD5, EXEC])
        argv = k8s._semgrep_argv('/workspace/.reports/semgrep.json', [], job=job)
        self.assertEqual([argv[i + 1] for i, arg in enumerate(argv) if arg == '--exclude-rule'], [MD5, EXEC])


if __name__ == '__main__':
    unittest.main()
