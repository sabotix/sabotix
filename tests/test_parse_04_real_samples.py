"""PARSE-04 (half A) — every built-in parser checked against real tool output.

Plan: internal plan PARSE-04.

The samples are `tests/fixtures/parsers/<parser>/real-<source>-<name>.<ext>`,
taken from third parties (mostly DefectDojo's unit-test scans, BSD-3-Clause,
pinned to one commit) and recorded file by file in
`tests/fixtures/parsers/THIRD_PARTY.md`. Each has a golden summary next to it,
`<report>.expected.json`, checked by hand against the report itself and against
DefectDojo's own expectation for the same file; `defectdojo.notes` in the
summary explains every difference.

The contract test (`test_parser_contract.py`) also reads the real samples,
because they are findings fixtures like any other.

Half B (PARSE-04B) checks its parsers in `test_parse_04b_real_samples.py`; the
golden-summary check here runs over every real sample in the tree, so its files
are held to the same summary rule.
"""
import copy
import io
import json
import os
import sys
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import parser_fixtures as fx
from services.parsers import _predefined_parsers

THIRD_PARTY = os.path.join(fx.FIXTURE_ROOT, 'THIRD_PARTY.md')

#: The parsers half A covers, each with at least MIN_FINDINGS real findings.
HALF_A = (
    'Trivy Scan', 'Snyk Scan', 'SARIF', 'Semgrep', 'OSV Scan', 'Dependency Check Scan', 'CycloneDX SBOM',
    'Gitleaks Scan', 'Trufflehog Scan', 'Semgrep JSON Report', 'Bandit Scan', 'Gosec Scanner', 'SonarQube Scan',
    'Anchore Grype', 'NPM Audit v7+ Scan', 'pip-audit Scan', 'Snyk Code Scan',
)
MIN_FINDINGS = 5

#: The finding fields a golden summary pins, for its first GOLDEN_FIRST findings.
GOLDEN_FIELDS = ('unique_id_from_tool', 'title', 'severity', 'cve', 'cwe', 'component_name',
                 'component_version', 'file_path', 'line')
GOLDEN_FIRST = 10


def real_samples(key=None):
    """(parser key, filename) of every real sample, or of one parser's."""
    keys = [key] if key else sorted(os.listdir(fx.FIXTURE_ROOT))
    out = []
    for k in keys:
        if not os.path.isdir(os.path.join(fx.FIXTURE_ROOT, k)):
            continue
        out += [(k, f) for f in fx.fixture_files(k) if fx.is_real_sample(f)]
    return out


def summarise(result):
    """The golden-summary view of a ScanParseResult."""
    return {
        'format_valid': result.format_valid,
        'scan_complete': result.scan_complete,
        'count': len(result.findings),
        'severities': dict(sorted(Counter(f.severity for f in result.findings).items())),
        'findings': [{name: getattr(f, name) for name in GOLDEN_FIELDS} for f in result.findings[:GOLDEN_FIRST]],
    }


def half_a_samples():
    """Half A's real samples. The two halves wrote their goldens in two layouts
    (a follow-up unifies them); each half's test file reads its own."""
    return [(key, filename) for key, filename in real_samples() if key in HALF_A]


def load_expected(key, filename):
    with open(fx.expected_path(key, filename), encoding='utf-8') as fh:
        return json.load(fh)


class GoldenSummaryTest(unittest.TestCase):

    def test_every_real_sample_has_a_golden_summary_and_a_source_row(self):
        """Every real sample, both halves, has a THIRD_PARTY.md row; every report
        with findings has a golden. Half B's clean runs have none: its own test
        file holds half B to its goldens (tests/test_parse_04b_real_samples.py)."""
        with open(THIRD_PARTY, encoding='utf-8') as fh:
            third_party = fh.read()
        self.assertTrue(real_samples())
        for key, filename in real_samples():
            with self.subTest(parser=key, sample=filename):
                if key in HALF_A or not filename.startswith('empty-'):
                    self.assertTrue(os.path.isfile(fx.expected_path(key, filename)), 'no .expected.json')
                self.assertIn(f'`{key}/{filename}`', third_party, 'no THIRD_PARTY.md row')

    def test_real_samples_match_their_golden_summary(self):
        # Half A's golden layout; half B's goldens have their own layout and test.
        for key, filename in half_a_samples():
            with self.subTest(parser=key, sample=filename):
                expected = load_expected(key, filename)
                self.assertEqual(expected['parser'], key)
                actual = summarise(fx.parse_fixture(key, filename))
                self.assertEqual({k: expected[k] for k in actual}, actual)

    def test_every_golden_summary_explains_itself(self):
        """Hand-checked, and compared with DefectDojo's expectation (or why not)."""
        for key, filename in half_a_samples():
            with self.subTest(parser=key, sample=filename):
                expected = load_expected(key, filename)
                self.assertTrue(expected.get('source'))
                self.assertTrue(expected.get('checked_by_hand'))
                self.assertIn('defectdojo', expected)

    def test_every_half_a_parser_has_enough_real_findings(self):
        for key in HALF_A:
            with self.subTest(parser=key):
                total = sum(load_expected(k, f)['count'] for k, f in real_samples(key))
                self.assertGreaterEqual(total, MIN_FINDINGS)


# ---------------------------------------------------------------------------
# Order independence on the real samples
# ---------------------------------------------------------------------------

def _reverse_lists(node, path):
    """Reverse the list(s) at `path` inside a parsed JSON document; '*' walks a list."""
    if not path:
        if isinstance(node, list):
            node.reverse()
        return
    head, rest = path[0], path[1:]
    if head == '*':
        for item in node if isinstance(node, list) else []:
            _reverse_lists(item, rest)
    elif isinstance(node, dict) and head in node:
        _reverse_lists(node[head], rest)


#: Where each JSON parser's findings sit, for reversing them. Paths are walked
#: in order; a list that is not there is skipped.
FINDING_LISTS = {
    'Trivy Scan': [('Results',), ('Results', '*', 'Vulnerabilities'), ('Results', '*', 'Misconfigurations'),
                   ('Results', '*', 'Secrets'), ()] + [
        # PARSE-12: a `trivy k8s` report's resource lists, each resource's results and their findings.
        path for key in ('Resources', 'Findings', 'Vulnerabilities', 'Misconfigurations')
        for path in ((key,), (key, '*', 'Results'), (key, '*', 'Results', '*', 'Vulnerabilities'),
                     (key, '*', 'Results', '*', 'Misconfigurations'), (key, '*', 'Results', '*', 'Secrets'))],
    'Snyk Scan': [('vulnerabilities',), ()],
    'SARIF': [('runs', '*', 'results')],
    'Semgrep': [('runs', '*', 'results')],
    'OSV Scan': [('results',), ('results', '*', 'packages'), ('results', '*', 'packages', '*', 'vulnerabilities')],
    'Dependency Check Scan': [('dependencies',)],
    'CycloneDX SBOM': [('vulnerabilities',), ('components',)],
    'Gitleaks Scan': [()],
    'Semgrep JSON Report': [('results',)],
    'Bandit Scan': [('results',)],
    'Gosec Scanner': [('Issues',)],
    'SonarQube Scan': [('issues',), ('hotspots',), ('components',)],
    'Anchore Grype': [('matches',)],
    'NPM Audit v7+ Scan': [],
    'pip-audit Scan': [('dependencies',)],
    'Snyk Code Scan': [('runs', '*', 'results')],
}


def _reversed_report(key, raw, filename):
    """The same report with its findings in reverse order, or None when not reorderable here."""
    if key == 'Trufflehog Scan':
        return b'\n'.join(reversed(raw.strip().split(b'\n'))) + b'\n'
    if key not in FINDING_LISTS or not filename.endswith(('.json', '.sarif')):
        return None
    data = json.loads(raw)
    for path in FINDING_LISTS[key]:
        _reverse_lists(data, path)
    return json.dumps(data).encode()


def _identities(result):
    return sorted((f.unique_id_from_tool, f.severity, f.title, f.cve, f.file_path or '', f.line or 0,
                   f.component_name, f.component_version) for f in result.findings)


class RealSampleOrderTest(unittest.TestCase):

    def test_reversing_the_findings_changes_nothing(self):
        parsers = _predefined_parsers()
        for key, filename in real_samples():
            raw = fx.read_fixture(key, filename)
            reversed_raw = _reversed_report(key, raw, filename)
            if reversed_raw is None:
                continue
            with self.subTest(parser=key, sample=filename):
                before = parsers[key].parse_report(io.BytesIO(raw), filename)
                after = parsers[key].parse_report(io.BytesIO(reversed_raw), filename)
                self.assertEqual((after.format_valid, after.scan_complete), (before.format_valid, before.scan_complete))
                self.assertEqual(_identities(after), _identities(before))


# ---------------------------------------------------------------------------
# Bugs the real samples found (each red first)
# ---------------------------------------------------------------------------

class OsvGitSourceTest(unittest.TestCase):
    """OSV-Scanner reports a git source as a package with a commit and no name.
    One such source used to reject the whole report (422)."""
    KEY = 'OSV Scan'
    SAMPLE = 'real-defectdojo-many-findings.json'

    def test_a_report_with_a_git_source_imports(self):
        result = fx.parse_fixture(self.KEY, self.SAMPLE)
        self.assertIs(result.format_valid, True, result.diagnostics)
        self.assertIs(result.scan_complete, True)
        self.assertEqual(len(result.findings), 66)          # DefectDojo's count for the same file

    def test_the_git_finding_is_identified_by_advisory_and_source_not_commit(self):
        findings = fx.parse_fixture(self.KEY, self.SAMPLE).findings
        git = [f for f in findings if f.file_path == '/tmprengine/']
        self.assertEqual(len(git), 1)
        self.assertEqual((git[0].component_name, git[0].component_version), ('', ''))
        self.assertNotIn('f5f3c22f3ed5a6804a2a8d9ee9fa43044cfa24a6', git[0].unique_id_from_tool)
        self.assertIn('f5f3c22f3ed5a6804a2a8d9ee9fa43044cfa24a6', git[0].description)

        data = json.loads(fx.read_fixture(self.KEY, self.SAMPLE))
        moved = copy.deepcopy(data)
        for r in moved['results']:
            for p in r['packages']:
                if p['package'].get('commit'):
                    p['package']['commit'] = '0' * 40
        again = _predefined_parsers()[self.KEY].parse_report(io.BytesIO(json.dumps(moved).encode()), self.SAMPLE)
        self.assertEqual([f.unique_id_from_tool for f in again.findings if f.file_path == '/tmprengine/'],
                         [git[0].unique_id_from_tool])

    def test_a_package_with_neither_name_nor_commit_is_still_rejected(self):
        data = {'results': [{'source': {'path': 'x', 'type': 'git'},
                             'packages': [{'package': {'name': '', 'commit': ''}, 'vulnerabilities': []}]}]}
        result = _predefined_parsers()[self.KEY].parse_report(io.BytesIO(json.dumps(data).encode()), 'x.json')
        self.assertIs(result.format_valid, False)


def _trivy(payload):
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return _predefined_parsers()['Trivy Scan'].parse_report(io.BytesIO(raw), 'trivy.json')


class TrivyCleanTargetTest(unittest.TestCase):
    """Organizer decision D1: Trivy omits empty arrays, so a scanned-and-clean
    target is {Target, Class, Type} and nothing else. With all three it is a
    clean target; anything less stays "cannot tell"."""
    ENVELOPE = {'SchemaVersion': 2, 'ArtifactName': 'img:1', 'ArtifactType': 'container_image'}

    def test_defectdojos_clean_report_is_complete(self):
        result = fx.parse_fixture('Trivy Scan', 'empty-real-defectdojo-scheme-2-no-vuln.json')
        self.assertEqual((result.format_valid, result.scan_complete, result.findings), (True, True, []))

    def test_a_report_with_one_clean_target_is_complete(self):
        result = fx.parse_fixture('Trivy Scan', 'real-defectdojo-scheme-2-many-vulns.json')
        self.assertIs(result.scan_complete, True, result.diagnostics)
        self.assertEqual(len(result.findings), 5)

    def test_anything_less_than_target_class_and_type_is_not_a_clean_target(self):
        for entry in ({}, {'Target': 'img (alpine 3.14.0)'}, {'Target': 'img', 'Class': 'os-pkgs'},
                      {'Target': 'img', 'Type': 'alpine'}, {'Class': 'os-pkgs', 'Type': 'alpine'},
                      {'Target': '', 'Class': 'os-pkgs', 'Type': 'alpine'},
                      {'Target': 'img', 'Class': ' ', 'Type': 'alpine'},
                      {'Target': 'img', 'Class': 1, 'Type': 'alpine'},
                      {'Target': ['img'], 'Class': 'os-pkgs', 'Type': 'alpine'}):
            with self.subTest(entry=entry):
                result = _trivy(dict(self.ENVELOPE, Results=[entry]))
                self.assertIs(result.format_valid, True)
                self.assertIsNone(result.scan_complete)
        for stub in ({'Results': [{}]}, {'Metadata': {}}, dict(self.ENVELOPE)):
            with self.subTest(stub=stub):
                self.assertIsNot(_trivy(stub).scan_complete, True)

    def test_a_clean_target_next_to_an_unusable_entry_is_still_not_complete(self):
        clean = {'Target': 'img', 'Class': 'os-pkgs', 'Type': 'alpine'}
        self.assertIsNone(_trivy(dict(self.ENVELOPE, Results=[clean, {}])).scan_complete)


class TrivyKubernetesTest(unittest.TestCase):
    """PARSE-12: `trivy k8s` output is read (organizer decision D2 refused it
    until then). DefectDojo's sample is the 0.41 shape, `Vulnerabilities` and
    `Misconfigurations` lists of resources; every finding is placed on its
    resource. The rest is in test_parse_12_trivy_k8s.py."""
    SAMPLE = 'real-defectdojo-kubernetes.json'

    def test_trivy_k8s_output_is_read_as_a_complete_report(self):
        result = fx.parse_fixture('Trivy Scan', self.SAMPLE)
        self.assertEqual((result.format_valid, result.scan_complete), (True, True), result.diagnostics)
        # DefectDojo's count for the same file: 10 vulnerabilities in 2 images, 10 misconfigurations in 4 manifests.
        self.assertEqual(len(result.findings), 20)
        self.assertEqual(Counter('misconfig' in f.tags for f in result.findings), {False: 10, True: 10})
        self.assertEqual({f.file_path for f in result.findings},
                         {'default/Deployment/redis-follower', 'default/Deployment/redis-leader'})
        self.assertTrue(all(f.unique_id_from_tool.startswith('k8s|default/Deployment/redis-')
                            for f in result.findings))

    def test_parse_reads_it_too(self):
        findings = _predefined_parsers()['Trivy Scan'].parse(fx.open_fixture('Trivy Scan', self.SAMPLE), 'k8s.json')
        self.assertEqual(len(findings), 20)



class TrufflehogSourceLocationTest(unittest.TestCase):
    """Trufflehog names the file and line under the source it scanned
    (SourceMetadata.Data.Git / .Github / .Filesystem / ...). Only Filesystem was
    read, so every git or GitHub secret had no path and no line, and secrets of
    one detector in different files shared one identity."""
    KEY = 'Trufflehog Scan'

    def findings(self, name):
        return fx.parse_fixture(self.KEY, name).findings

    def test_git_and_github_sources_give_file_and_line(self):
        for name in ('real-defectdojo-v3-git-redacted.json', 'real-defectdojo-v3-github-redacted.json'):
            with self.subTest(sample=name):
                located = sorted((f.title, f.file_path, f.line) for f in self.findings(name))
                self.assertEqual(located, [('Exposed Secret: AWS', 'keys', 4),
                                           ('Exposed Secret: PrivateKey', 'keys', 1),
                                           ('Exposed Secret: URI', 'keys', 3)])

    def test_the_same_secret_reported_twice_is_one_finding(self):
        """Trufflehog wrote the URI secret twice, byte for byte (same commit, file, line)."""
        uids = [f.unique_id_from_tool for f in self.findings('real-defectdojo-v3-git-redacted.json')]
        self.assertEqual(len(uids), len(set(uids)))

    def test_one_detector_in_two_files_is_two_findings(self):
        line = json.loads(fx.read_fixture(self.KEY, 'real-defectdojo-v3-git-redacted.json').splitlines()[0])
        other = copy.deepcopy(line)
        other['SourceMetadata']['Data']['Git']['file'] = 'config/prod.env'
        raw = (json.dumps(line) + '\n' + json.dumps(other) + '\n').encode()
        findings = _predefined_parsers()[self.KEY].parse_report(io.BytesIO(raw), 't.json').findings
        self.assertEqual(sorted(f.file_path for f in findings), ['config/prod.env', 'keys'])
        self.assertEqual(len({f.unique_id_from_tool for f in findings}), 2)

    def test_the_masked_secret_never_shows_the_original(self):
        for f in self.findings('real-defectdojo-v3-git-redacted.json'):
            self.assertNotIn('AKIA', f.description)



class RepeatedResultTest(unittest.TestCase):
    """A tool that reports the same issue at the same place twice (Gitleaks: the
    same secret in two commits; Bandit: one test twice on a line) gives one
    finding, as Semgrep and Gosec already do. Import merged them anyway; now
    the parse result says so too."""

    def test_gitleaks_one_secret_in_two_commits_is_one_finding(self):
        findings = fx.parse_fixture('Gitleaks Scan', 'real-defectdojo-gitleaks8-many.json').findings
        uids = [f.unique_id_from_tool for f in findings]
        self.assertEqual(len(uids), len(set(uids)))
        self.assertEqual(uids.count('aws-access-token|/conf/aws.tf|2'), 1)
        self.assertEqual(len(findings), 3)

    def test_bandit_one_test_twice_on_a_line_is_one_finding(self):
        findings = fx.parse_fixture('Bandit Scan', 'real-defectdojo-many-vulns.json').findings
        uids = [f.unique_id_from_tool for f in findings]
        self.assertEqual(len(uids), len(set(uids)))
        self.assertEqual(len(findings), 213)



class DependencyCheckFilePathTest(unittest.TestCase):
    """Organizer decision D8(b): a pretty-printed report puts <filePath> text on
    its own indented line; the path and the identity must not carry that
    whitespace."""
    KEY = 'Dependency Check Scan'

    def test_an_indented_file_path_is_stripped(self):
        xml = b"""<?xml version="1.0"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.2.5.xsd">
  <dependencies>
    <dependency>
      <fileName>lodash-4.17.15.tgz</fileName>
      <filePath>
                /app/node_modules/lodash-4.17.15.tgz
            </filePath>
      <vulnerabilities><vulnerability><name>CVE-2021-23337</name><severity>HIGH</severity>
        <description>Command injection.</description></vulnerability></vulnerabilities>
    </dependency>
  </dependencies>
</analysis>"""
        findings = _predefined_parsers()[self.KEY].parse_report(io.BytesIO(xml), 'dc.xml').findings
        self.assertEqual(findings[0].file_path, '/app/node_modules/lodash-4.17.15.tgz')
        self.assertTrue(findings[0].unique_id_from_tool.startswith('/app/node_modules/'))

    def test_the_real_sample_has_no_whitespace_in_paths(self):
        for f in fx.parse_fixture(self.KEY, 'real-defectdojo-multiple-vulnerabilities.xml').findings:
            self.assertEqual(f.file_path, f.file_path.strip())
            self.assertEqual(f.unique_id_from_tool, f.unique_id_from_tool.strip())

    def test_a_json_file_path_is_stripped_too(self):
        data = {'dependencies': [{'fileName': 'lodash-4.17.15.tgz', 'filePath': '  /app/lodash-4.17.15.tgz\n',
                                  'vulnerabilities': [{'name': 'CVE-2021-23337', 'severity': 'HIGH',
                                                       'description': 'Command injection.'}]}]}
        findings = _predefined_parsers()[self.KEY].parse_report(io.BytesIO(json.dumps(data).encode()), 'dc.json').findings
        self.assertEqual(findings[0].file_path, '/app/lodash-4.17.15.tgz')



class SarifRepeatedResultTest(unittest.TestCase):
    """Organizer decision D9: ShellCheck (DefectDojo's bash-report.sarif) reports
    one rule twice on a line at different columns. One finding per identity:
    the first by position, or a later one when it is more severe."""

    def test_the_real_sample_has_one_finding_per_identity(self):
        findings = fx.parse_fixture('SARIF', 'real-defectdojo-bash-report.sarif').findings
        uids = [f.unique_id_from_tool for f in findings]
        self.assertEqual(len(uids), len(set(uids)))

    def test_the_more_severe_repeat_wins_and_keeps_the_first_position(self):
        def result(level, col):
            return {'ruleId': 'R1', 'level': level, 'message': {'text': 'm'},
                    'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'a.sh'},
                                                        'region': {'startLine': 3, 'startColumn': col}}}]}
        other = {'ruleId': 'R2', 'level': 'note', 'message': {'text': 'n'},
                 'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'b.sh'},
                                                     'region': {'startLine': 9}}}]}
        log = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'shellcheck'}},
                                             'results': [result('warning', 1), other, result('error', 7)]}]}
        findings = _predefined_parsers()['SARIF'].parse_report(io.BytesIO(json.dumps(log).encode()), 'x.sarif').findings
        self.assertEqual([(f.unique_id_from_tool.split('|')[0], f.severity) for f in findings],
                         [('R1', 'High'), ('R2', 'Low')])

    def test_results_without_a_location_are_never_merged(self):
        """Without a location or fingerprint the identity falls back to the rule
        id, which says nothing about "the same place": keep them all."""
        log = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'x'}}, 'results': [
            {'ruleId': 'S001', 'level': 'warning', 'message': {'text': 'one'}, 'locations': []},
            {'ruleId': 'S001', 'level': 'note', 'message': {'text': 'two'}, 'locations': []}]}]}
        findings = _predefined_parsers()['SARIF'].parse_report(io.BytesIO(json.dumps(log).encode()), 'x.sarif').findings
        self.assertEqual([f.severity for f in findings], ['Medium', 'Low'])

    def test_the_sast_parsers_share_the_rule(self):
        from services.parsers.base import ParsedFinding
        from services.parsers.identity import one_per_identity
        a, b, c = (ParsedFinding(title='t', severity=s, description='', unique_id_from_tool=u)
                   for s, u in (('Low', 'x'), ('High', 'y'), ('Critical', 'x')))
        self.assertEqual([(f.unique_id_from_tool, f.severity) for f in one_per_identity([a, b, c])],
                         [('x', 'Critical'), ('y', 'High')])
        blank = [ParsedFinding(title='t', severity='Low', description='', unique_id_from_tool='') for _ in range(2)]
        self.assertEqual(len(one_per_identity(blank)), 2)



class SnykIdentityTest(unittest.TestCase):
    """Organizer decision D10: a Snyk id is an advisory, not a finding. One
    advisory in three projects (DefectDojo's all-projects_many_vulns.json) was
    one finding; the same package reached by several dependency paths (a
    container report) was many. The identity is id|package@version|target."""
    KEY = 'Snyk Scan'

    def test_one_advisory_in_three_projects_is_three_findings(self):
        findings = fx.parse_fixture(self.KEY, 'real-defectdojo-all-projects-many-vulns.json').findings
        guava = sorted(f.unique_id_from_tool for f in findings if 'GUAVA-1015415' in f.unique_id_from_tool)
        self.assertEqual(guava, [
            'SNYK-JAVA-COMGOOGLEGUAVA-1015415|com.google.guava:guava@22.0|project-a\\pom.xml',
            'SNYK-JAVA-COMGOOGLEGUAVA-1015415|com.google.guava:guava@29.0-jre|pom.xml',
            'SNYK-JAVA-COMGOOGLEGUAVA-1015415|com.google.guava:guava@29.0-jre|project-b\\pom.xml',
        ])

    def test_one_package_reached_by_several_paths_is_one_finding(self):
        for name in ('real-defectdojo-snykcontainer-issue-9270.json', 'real-defectdojo-single-project-many-vulns.json',
                     'real-defectdojo-all-projects-many-vulns.json'):
            with self.subTest(sample=name):
                uids = [f.unique_id_from_tool for f in fx.parse_fixture(self.KEY, name).findings]
                self.assertEqual(len(uids), len(set(uids)))



class CycloneDxVulnerabilityTest(unittest.TestCase):
    """Organizer decision D11 and what the real BOMs showed: `cve` holds only a
    CVE id (OSS Index names vulnerabilities by UUID and puts the CVE in
    `references`; GHSA ids stay out), and a vulnerability affecting several
    components is a finding on each (only the first used to be read)."""
    KEY = 'CycloneDX SBOM'

    def findings(self, name):
        return fx.parse_fixture(self.KEY, name).findings

    def test_cve_holds_only_a_cve_id(self):
        for name in ('real-defectdojo-jake2.json', 'real-defectdojo-log4j.json', 'real-defectdojo-issue-9277.json'):
            for f in self.findings(name):
                with self.subTest(sample=name, uid=f.unique_id_from_tool):
                    if f.cve:
                        self.assertRegex(f.cve, r'^CVE-\d{4}-\d{4,}$')

    def by_vulnerability(self, name):
        return {f.unique_id_from_tool.split('|')[0]: f for f in self.findings(name)}

    def test_a_cve_named_in_the_references_is_the_cve(self):
        found = self.by_vulnerability('real-defectdojo-jake2.json')['c7129ff8-08bc-4afe-82ec-7d97b9491741']
        self.assertEqual(found.cve, 'CVE-2021-33203')
        self.assertEqual(found.unique_id_from_tool, 'c7129ff8-08bc-4afe-82ec-7d97b9491741|Django@2.0')

    def test_a_ghsa_id_is_not_a_cve(self):
        self.assertEqual(self.by_vulnerability('real-defectdojo-log4j.json')['GHSA-7rjr-3q55-vv33'].cve, '')

    def test_every_affected_component_is_a_finding(self):
        data = json.loads(fx.read_fixture(self.KEY, 'real-defectdojo-issue-9277.json'))
        expected = sum(len(v.get('affects') or []) for v in data['vulnerabilities'])
        findings = self.findings('real-defectdojo-issue-9277.json')
        self.assertEqual(len(findings), expected)
        self.assertEqual(expected, 14)

    def test_each_affected_component_has_its_own_tool_identity(self):
        """Import matches on unique_id_from_tool before the hash, so a vulnerability
        on three components needs three identities, or it is stored once (the
        local preview stored 10 of issue_9277's 14 findings)."""
        findings = self.findings('real-defectdojo-issue-9277.json')
        uids = [f.unique_id_from_tool for f in findings]
        self.assertEqual(len(set(uids)), len(uids))
        self.assertIn('CVE-2022-27943|libstdc++6@12.3.0-1ubuntu1~22.04', uids)
        self.assertIn('TEMP-0290435-0B57B5', uids)        # its ref names no component

    def test_identity_is_the_vulnerability_and_the_component(self):
        from services.dedup_service import DedupService
        self.assertEqual(DedupService.HASH_FIELDS_PER_SCAN_TYPE[self.KEY],
                         ['unique_id_from_tool', 'component_name', 'component_version'])
        dedup = DedupService(None)
        findings = self.findings('real-defectdojo-issue-9277.json')
        hashes = {dedup.compute_hash(f, self.KEY) for f in findings}
        self.assertEqual(len(hashes), len(findings))



class SarifKindTest(unittest.TestCase):
    """Organizer decision D12: SARIF `kind` "pass" (the rule ran and found no
    problem) and "notApplicable" are not findings. DefectDojo's flawfinder.sarif
    carries one "pass" result; it was imported as a finding."""

    def test_a_passed_check_is_not_a_finding(self):
        result = fx.parse_fixture('SARIF', 'real-defectdojo-flawfinder.sarif')
        self.assertEqual(len(result.findings), 53)                  # DefectDojo's count for the same file

    def test_only_pass_and_not_applicable_are_skipped(self):
        def result(kind, rule):
            r = {'ruleId': rule, 'level': 'warning', 'message': {'text': 'm'},
                 'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'a.c'}, 'region': {'startLine': 1}}}]}
            if kind is not None:
                r['kind'] = kind
            return r
        kinds = [None, 'fail', 'open', 'review', 'informational', 'pass', 'notApplicable']
        log = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'x'}},
                                             'results': [result(k, f'R{i}') for i, k in enumerate(kinds)]}]}
        findings = _predefined_parsers()['SARIF'].parse_report(io.BytesIO(json.dumps(log).encode()), 'x.sarif').findings
        self.assertEqual(sorted(f.unique_id_from_tool.split('|')[0] for f in findings), ['R0', 'R1', 'R2', 'R3', 'R4'])



class SarifDefaultLevelTest(unittest.TestCase):
    """Organizer decision D14, SARIF 2.1.0 §3.27.10: a result without `level`
    takes its rule's defaultConfiguration.level. Only properties.problem.severity
    was read, so CodeQL, flawfinder and (in production) Semgrep results whose
    level sits on the rule all read as Medium."""

    def severities(self, key, name):
        return dict(Counter(f.severity for f in fx.parse_fixture(key, name).findings))

    def test_codeql_takes_the_rule_level(self):
        self.assertEqual(self.severities('SARIF', 'real-defectdojo-codeql-output.sarif'),
                         {'Low': 57, 'High': 11, 'Medium': 4})

    def test_flawfinder_takes_the_rule_level(self):
        findings = fx.parse_fixture('SARIF', 'real-defectdojo-flawfinder.sarif').findings
        self.assertEqual((findings[0].file_path, findings[0].line, findings[0].severity),
                         ('src/tree/param.cc', 29, 'High'))            # DefectDojo says High too

    def test_the_order_is_result_rule_default_problem_severity_then_warning(self):
        def log(result_level, default_level, problem_severity):
            rule = {'id': 'R'}
            if default_level:
                rule['defaultConfiguration'] = {'level': default_level}
            if problem_severity:
                rule['properties'] = {'problem': {'severity': problem_severity}}
            result = {'ruleId': 'R', 'message': {'text': 'm'},
                      'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'a.c'}, 'region': {'startLine': 1}}}]}
            if result_level:
                result['level'] = result_level
            return {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'x', 'rules': [rule]}}, 'results': [result]}]}
        cases = [(('note', 'error', 'error'), 'Low'), ((None, 'error', 'recommendation'), 'High'),
                 ((None, 'note', None), 'Low'), ((None, None, 'high'), 'High'), ((None, None, None), 'Medium'),
                 ((None, 'none', None), 'Info')]
        for (result_level, default_level, problem), expected in cases:
            with self.subTest(result=result_level, default=default_level, problem=problem):
                raw = json.dumps(log(result_level, default_level, problem)).encode()
                finding = _predefined_parsers()['SARIF'].parse_report(io.BytesIO(raw), 'x.sarif').findings[0]
                self.assertEqual(finding.severity, expected)



class SarifRuleCweTest(unittest.TestCase):
    """Flawfinder names a rule's CWE as a SARIF taxonomy relationship and a
    cwe.mitre.org help link; neither was read, so every flawfinder finding had
    no CWE (DefectDojo reads CWE-327 for the first one). Both are fallbacks
    after the existing sources, so tagged rules (Semgrep) are unchanged."""

    def test_flawfinder_rules_give_their_cwe(self):
        first = fx.parse_fixture('SARIF', 'real-defectdojo-flawfinder.sarif').findings[0]
        self.assertEqual(first.cwe, '327')

    def test_relationship_and_help_link_are_read(self):
        def log(rule):
            rule = dict(rule, id='R')
            return {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'x', 'rules': [rule]}}, 'results': [
                {'ruleId': 'R', 'level': 'error', 'message': {'text': 'm'},
                 'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'a.c'}, 'region': {'startLine': 1}}}]}]}]}
        cases = [
            ({'relationships': [{'target': {'id': 'CWE-120', 'toolComponent': {'name': 'CWE'}}}]}, '120'),
            ({'helpUri': 'https://cwe.mitre.org/data/definitions/79.html'}, '79'),
            ({'relationships': [{'target': {'id': 'OTHER-1', 'toolComponent': {'name': 'owasp'}}}]}, ''),
            ({'properties': {'tags': ['CWE-89: SQL Injection']},
              'relationships': [{'target': {'id': 'CWE-120', 'toolComponent': {'name': 'CWE'}}}]}, '89'),
        ]
        for rule, expected in cases:
            with self.subTest(rule=rule):
                raw = json.dumps(log(rule)).encode()
                finding = _predefined_parsers()['SARIF'].parse_report(io.BytesIO(raw), 'x.sarif').findings[0]
                self.assertEqual(finding.cwe, expected)



def _preview_script():
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'scripts', 'parser_preview.py')
    spec = importlib.util.spec_from_file_location('parser_preview', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PreviewScriptTest(unittest.TestCase):
    """scripts/parser_preview.py: local only, and it reads the folder."""

    def test_anything_but_localhost_is_refused(self):
        preview = _preview_script()
        for url, what in (('https://app.example.com', 'app'), ('http://10.0.0.5:5055', 'app'),
                          ('postgresql://u:p@postgresql-0:5432/secops', 'database'),
                          ('postgresql://u:p@db.example.com/parser_preview', 'database'), ('not a url', 'app')):
            with self.subTest(url=url):
                with self.assertRaises(preview.NotLocal) as ctx:
                    preview.require_local(url, what)
                self.assertNotIn(':p@', str(ctx.exception))       # the password is never echoed
        for url, what in (('http://127.0.0.1:5055', 'app'), ('http://localhost:5055/', 'app'),
                          ('postgresql://u:p@127.0.0.1:55563/parser_preview', 'database')):
            with self.subTest(url=url):
                self.assertEqual(preview.require_local(url, what), url)

    def test_every_real_sample_is_found_and_named_by_its_parser(self):
        preview = _preview_script()
        found = {(parser, name) for parser, name, _path in preview.real_samples()}
        expected = {(k, f) for k, f in real_samples() if f.startswith('real-')}
        self.assertEqual(found, expected)
        self.assertEqual(preview.project_name('NPM Audit v7+ Scan'), 'preview-npm-audit-v7-scan')
        self.assertEqual(preview.project_name('SARIF'), 'preview-sarif')


if __name__ == '__main__':
    unittest.main()
