"""PARSE-12: the Trivy Kubernetes report (`trivy k8s --format json`) under `Trivy Scan`.

Plan: internal plan PARSE-12. Decisions: one Project per cluster, its Environment the cluster name,
and namespace, kind and name in every finding's identity, location and tags (K1 a); the same `Trivy Scan` key (K2 a);
the cluster name is not in the identity (K3 a); a resource Trivy could not scan (`Error`) makes the report close
nothing (K4); the summary report is read and never closes anything (K5 a); a vulnerability is a finding per workload
(K6 a).

Trivy writes the report in three shapes, all with `ClusterName` (pkg/k8s/report): `Resources` (0.42 and later,
`--report all`, the default), `Findings` (`--report summary`) and, up to 0.41, `Vulnerabilities` plus
`Misconfigurations`. A resource is {Namespace, Kind, Name, Metadata, Results, Error}, and its `Results` are ordinary
Trivy results. Fixtures: `tests/fixtures/parsers/Trivy Scan/k8s-*.json` and `empty-k8s-resources.json` (synthetic,
built from Trivy's report structures), and `real-defectdojo-kubernetes.json` (DefectDojo's sample, the 0.41 shape).
Pure Python: no database.

Follow-ups (open questions 2 and 3 of the plan): the source classification of a finding follows the parser's own
`sca` / `os-package` tags (`SourceClassificationTest`), and a cluster report claims `vulnerability` only when it has
image results (`ScopeInferenceTest`; the database-backed v2 test is `test_parse_12_v2_scope.py`).
"""
import copy
import io
import json
import os
import random
import sys
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.findings_service import FindingsService  # noqa: E402
from services.parsers import ParseError, _predefined_parsers  # noqa: E402
from services.parsers.base import (  # noqa: E402
    CLASS_LICENSE, CLASS_MISCONFIGURATION, CLASS_SECRET, CLASS_VULNERABILITY, scan_class_from_tags,
    scan_scope_from_declaration,
)
from tests import parser_fixtures as fx  # noqa: E402

KEY = 'Trivy Scan'
RESOURCES = 'k8s-resources.json'
SUMMARY = 'k8s-summary.json'
ERROR = 'k8s-resource-error.json'
CLEAN = 'empty-k8s-resources.json'
LEGACY = 'real-defectdojo-kubernetes.json'
#: The two real `trivy k8s` 0.74.0 runs of PARSE-12-F1 (`test_parse_12_f1_real_kind.py`) are cluster reports too.
REAL_KIND = ('run-trivy-0.74.0-kind-k8s.json', 'run-trivy-0.74.0-kind-k8s-skip-images.json')
K8S_FIXTURES = (RESOURCES, SUMMARY, ERROR, CLEAN, LEGACY) + REAL_KIND

IMAGE_TARGET = 'registry.example.test/shop/api:1.4.2 (debian 12.7)'
#: The image target as the identity holds it: without its tag (`trivy._dedup_target`).
IMAGE_KEY = 'registry.example.test/shop/api (debian 12.7)'
DIGEST = 'registry.example.test/shop/api@sha256:'


def _load(name):
    return json.loads(fx.read_fixture(KEY, name))


def _parse(report, filename='k8s.json'):
    raw = report if isinstance(report, bytes) else json.dumps(report).encode()
    return _predefined_parsers()[KEY].parse_report(io.BytesIO(raw), filename)


def _by_uid(result):
    return {f.unique_id_from_tool: f for f in result.findings}


def _uids(result):
    return sorted(f.unique_id_from_tool for f in result.findings)


def _resource(namespace, kind, name, results, **extra):
    resource = {'Kind': kind, 'Name': name, 'Results': results, **extra}
    if namespace is not None:
        resource['Namespace'] = namespace
    return resource


def _vulnerable_image(target=IMAGE_TARGET, cve='CVE-2024-11111', package='libexample1'):
    return {'Target': target, 'Class': 'os-pkgs', 'Type': 'debian',
            'Vulnerabilities': [{'VulnerabilityID': cve, 'PkgName': package, 'InstalledVersion': '1.2.3-1',
                                 'Severity': 'HIGH', 'Description': 'Synthetic.'}]}


def _cluster(*resources, cluster='kind-parse12'):
    return {'ClusterName': cluster, 'Resources': list(resources)}


# ---------------------------------------------------------------------------
# The three shapes
# ---------------------------------------------------------------------------

class ThreeShapesTest(unittest.TestCase):

    def test_the_resources_report_is_read_and_complete(self):
        result = fx.parse_fixture(KEY, RESOURCES)
        self.assertEqual((result.format_valid, result.scan_complete), (True, True), result.diagnostics)
        self.assertEqual(len(result.findings), 11)
        self.assertEqual(result.scanned_classes,
                         frozenset({CLASS_VULNERABILITY, CLASS_SECRET, CLASS_MISCONFIGURATION}))
        self.assertTrue(result.may_close_old)

    def test_the_findings_by_identity(self):
        found = _by_uid(fx.parse_fixture(KEY, RESOURCES))
        self.assertEqual(sorted(found), sorted([
            f'k8s|payments/Deployment/api|{IMAGE_KEY}|CVE-2024-11111|libexample1',
            f'k8s|payments/Deployment/api|{IMAGE_KEY}|CVE-2024-22222|libexample1',
            'k8s|payments/Deployment/api|app/package-lock.json|GHSA-aaaa-bbbb-cccc|left-pad-example',
            'k8s|payments/Deployment/api|/app/.env|aws-access-key-id|3',
            'k8s|payments/Deployment/api|KSV001',
            'k8s|payments/Deployment/api|KSV012',
            f'k8s|billing/Deployment/api|{IMAGE_KEY}|CVE-2024-11111|libexample1',
            'k8s|ClusterRole/ci-deployer|KSV041',
            'k8s|ClusterRole/ci-deployer|KSV046',
            'k8s|payments/Role/secret-reader|KSV113',
            'k8s|NodeInfo/kind-control-plane|KCV0079',
        ]))

    def test_the_legacy_report_is_read_and_complete(self):
        """Trivy 0.41 and earlier: `Vulnerabilities` and `Misconfigurations` lists of resources. DefectDojo: 20."""
        result = fx.parse_fixture(KEY, LEGACY)
        self.assertEqual((result.format_valid, result.scan_complete), (True, True), result.diagnostics)
        self.assertEqual(len(result.findings), 20)
        self.assertEqual(len({f.unique_id_from_tool for f in result.findings}), 20)
        found = _by_uid(result)
        vuln = found['k8s|default/Deployment/redis-follower|gcr.io/google_samples/gb-redis-follower (debian 10.4)'
                     '|CVE-2020-27350|apt']
        self.assertEqual((vuln.severity, vuln.cve, vuln.component_name, vuln.component_version),
                         ('Medium', 'CVE-2020-27350', 'apt', '1.8.2.1'))
        self.assertEqual(vuln.file_path, 'default/Deployment/redis-follower')
        self.assertIn('arn:aws:eks:us-east-1:576036489467:cluster/monitoring-test-cluster', vuln.description)
        misconfig = found['k8s|default/Deployment/redis-leader|KSV012']
        self.assertEqual((misconfig.title, misconfig.severity), ('KSV012: Runs as root user', 'Medium'))

    def test_the_summary_report_is_read_but_never_complete(self):
        result = fx.parse_fixture(KEY, SUMMARY)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)
        self.assertTrue(any(d.startswith('summary report cannot close findings') for d in result.diagnostics),
                        result.diagnostics)

    def test_the_summary_of_a_cluster_names_the_findings_its_full_report_names(self):
        """The summary merges a workload's config and image resources; the identities stay the same."""
        self.assertEqual(_uids(fx.parse_fixture(KEY, SUMMARY)), _uids(fx.parse_fixture(KEY, RESOURCES)))

    def test_a_clean_cluster_is_complete_with_no_findings(self):
        result = fx.parse_fixture(KEY, CLEAN)
        self.assertEqual((result.format_valid, result.scan_complete, result.findings), (True, True, []),
                         result.diagnostics)
        self.assertEqual(result.scanned_classes,
                         frozenset({CLASS_VULNERABILITY, CLASS_SECRET, CLASS_MISCONFIGURATION}))

    def test_parse_reads_it_directly_too(self):
        findings = _predefined_parsers()[KEY].parse(fx.open_fixture(KEY, RESOURCES), RESOURCES)
        self.assertEqual(len(findings), 11)


# ---------------------------------------------------------------------------
# Identity, location, tags, description
# ---------------------------------------------------------------------------

class IdentityTest(unittest.TestCase):

    def test_the_same_name_in_two_namespaces_is_two_identities(self):
        report = _cluster(_resource('payments', 'Deployment', 'api', [_vulnerable_image()]),
                          _resource('billing', 'Deployment', 'api', [_vulnerable_image()]))
        result = _parse(report)
        self.assertIs(result.scan_complete, True, result.diagnostics)
        self.assertEqual(_uids(result), [
            f'k8s|billing/Deployment/api|{IMAGE_KEY}|CVE-2024-11111|libexample1',
            f'k8s|payments/Deployment/api|{IMAGE_KEY}|CVE-2024-11111|libexample1',
        ])
        self.assertEqual(sorted(f.file_path for f in result.findings),
                         ['billing/Deployment/api', 'payments/Deployment/api'])

    def test_the_same_manifest_check_in_two_namespaces_is_two_identities(self):
        config = {'Target': 'Deployment/api', 'Class': 'config', 'Type': 'kubernetes',
                  'Misconfigurations': [{'ID': 'KSV001', 'Title': 'Can elevate its own privileges',
                                         'Severity': 'MEDIUM'}]}
        result = _parse(_cluster(_resource('payments', 'Deployment', 'api', [config]),
                                 _resource('billing', 'Deployment', 'api', [copy.deepcopy(config)])))
        self.assertEqual(_uids(result), ['k8s|billing/Deployment/api|KSV001', 'k8s|payments/Deployment/api|KSV001'])

    def test_the_same_image_in_two_deployments_is_two_findings(self):
        """K6 (a): the workload owns the fix, so each workload running the image has its own finding."""
        report = _cluster(_resource('payments', 'Deployment', 'api', [_vulnerable_image()]),
                          _resource('payments', 'Deployment', 'worker', [_vulnerable_image()]))
        result = _parse(report)
        self.assertEqual(len(result.findings), 2)
        self.assertEqual(len(set(_uids(result))), 2)
        self.assertEqual({f.cve for f in result.findings}, {'CVE-2024-11111'})
        # In the fixture: payments/api and billing/api run the same image, and each has the CVE.
        fixture = [f for f in fx.parse_fixture(KEY, RESOURCES).findings if f.cve == 'CVE-2024-11111']
        self.assertEqual(sorted(f.file_path for f in fixture), ['billing/Deployment/api', 'payments/Deployment/api'])

    def test_the_cluster_name_is_not_in_the_identity(self):
        """K3 (a): the cluster is the stream's Environment; a renamed kube context must not re-create every finding."""
        report = _load(RESOURCES)
        renamed = dict(report, ClusterName='arn:aws:eks:eu-west-1:000000000000:cluster/renamed')
        self.assertEqual(_uids(_parse(renamed)), _uids(_parse(report)))
        self.assertFalse([uid for uid in _uids(_parse(report)) if 'kind-parse12' in uid])

    def test_the_image_tag_is_not_in_the_identity(self):
        """As in an image report: a new build of the same image under a new tag is the same finding."""
        report = _cluster(_resource('payments', 'Deployment', 'api', [_vulnerable_image()]))
        retagged = _cluster(_resource('payments', 'Deployment', 'api', [
            _vulnerable_image(target='registry.example.test/shop/api:1.4.3 (debian 12.7)')]))
        self.assertEqual(_uids(_parse(retagged)), _uids(_parse(report)))

    def test_location_tags_and_description(self):
        found = _by_uid(fx.parse_fixture(KEY, RESOURCES))
        vuln = found[f'k8s|payments/Deployment/api|{IMAGE_KEY}|CVE-2024-11111|libexample1']
        self.assertEqual(vuln.file_path, 'payments/Deployment/api')
        self.assertEqual(vuln.tags, ['trivy', 'os-package', 'k8s', 'k8s-namespace:payments', 'k8s-kind:Deployment'])
        self.assertEqual((vuln.title, vuln.severity, vuln.component_name, vuln.component_version, vuln.mitigation),
                         ('libexample1 - CVE-2024-11111', 'Critical', 'libexample1', '1.2.3-1', '1.2.3-2'))
        self.assertEqual(vuln.cvssv3_score, 9.8)
        self.assertTrue(vuln.description.startswith('A heap overflow in the example parser.'))
        for text in ('kind-parse12', 'payments/Deployment/api', IMAGE_TARGET, DIGEST):
            self.assertIn(text, vuln.description)

        npm = found['k8s|payments/Deployment/api|app/package-lock.json|GHSA-aaaa-bbbb-cccc|left-pad-example']
        self.assertEqual(npm.tags[:3], ['trivy', 'sca', 'ecosystem:npm'])
        self.assertEqual(npm.tags[-3:], ['k8s', 'k8s-namespace:payments', 'k8s-kind:Deployment'])
        self.assertIn('app/package-lock.json', npm.description)

        secret = found['k8s|payments/Deployment/api|/app/.env|aws-access-key-id|3']
        self.assertEqual((secret.severity, secret.line, secret.file_path), ('Critical', 3, 'payments/Deployment/api'))
        self.assertIn('/app/.env', secret.description)
        self.assertEqual(scan_class_from_tags(secret.tags), CLASS_SECRET)

        misconfig = found['k8s|payments/Deployment/api|KSV001']
        self.assertEqual(misconfig.tags, ['trivy', 'misconfig', 'k8s', 'k8s-namespace:payments', 'k8s-kind:Deployment'])
        self.assertEqual((misconfig.title, misconfig.severity), ('KSV001: Can elevate its own privileges', 'Medium'))
        self.assertIn('allowPrivilegeEscalation', misconfig.mitigation)
        self.assertEqual(scan_class_from_tags(misconfig.tags), CLASS_MISCONFIGURATION)

    def test_rbac_and_node_misconfigurations(self):
        found = _by_uid(fx.parse_fixture(KEY, RESOURCES))
        cluster_role = found['k8s|ClusterRole/ci-deployer|KSV041']
        self.assertEqual(cluster_role.file_path, 'ClusterRole/ci-deployer')
        self.assertEqual(cluster_role.tags, ['trivy', 'misconfig', 'k8s', 'k8s-kind:ClusterRole'])
        self.assertEqual((cluster_role.title, cluster_role.severity), ('KSV041: Manage secrets', 'Critical'))
        role = found['k8s|payments/Role/secret-reader|KSV113']
        self.assertEqual(role.tags, ['trivy', 'misconfig', 'k8s', 'k8s-namespace:payments', 'k8s-kind:Role'])
        node = found['k8s|NodeInfo/kind-control-plane|KCV0079']
        self.assertEqual((node.file_path, node.severity), ('NodeInfo/kind-control-plane', 'High'))
        self.assertEqual(node.tags, ['trivy', 'misconfig', 'k8s', 'k8s-kind:NodeInfo'])
        for finding in (cluster_role, role, node):
            with self.subTest(finding.unique_id_from_tool):
                self.assertEqual(scan_class_from_tags(finding.tags), CLASS_MISCONFIGURATION)
                self.assertIn('kind-parse12', finding.description)

    def test_a_check_on_another_target_keeps_the_target(self):
        """Only the resource's own manifest (`Kind/Name`) is left out of a misconfiguration's identity."""
        dockerfile = {'Target': 'Dockerfile', 'Class': 'config', 'Type': 'dockerfile',
                      'Misconfigurations': [{'ID': 'DS002', 'Title': 'Image user should not be root',
                                             'Severity': 'HIGH'}]}
        finding = _parse(_cluster(_resource('payments', 'Deployment', 'api', [dockerfile]))).findings[0]
        self.assertEqual(finding.unique_id_from_tool, 'k8s|payments/Deployment/api|Dockerfile|DS002')
        self.assertIn('Dockerfile', finding.description)

    def test_a_licence_result_keeps_its_licence_identity(self):
        licences = {'Target': 'app/package-lock.json', 'Class': 'license', 'Type': 'npm',
                    'Licenses': [{'Name': 'GPL-3.0', 'PkgName': 'copyleft-lib', 'Category': 'restricted',
                                  'Severity': 'HIGH', 'FilePath': 'app/package-lock.json'}]}
        finding = _parse(_cluster(_resource('payments', 'Deployment', 'api', [licences]))).findings[0]
        self.assertEqual(finding.unique_id_from_tool,
                         'k8s|payments/Deployment/api|license|app/package-lock.json|copyleft-lib|GPL-3.0')
        self.assertEqual(scan_class_from_tags(finding.tags), CLASS_LICENSE)
        self.assertEqual(finding.file_path, 'payments/Deployment/api')


# ---------------------------------------------------------------------------
# Completeness (K4, K5)
# ---------------------------------------------------------------------------

class CompletenessTest(unittest.TestCase):

    def test_a_resource_trivy_could_not_scan_closes_nothing(self):
        """K4: the resource with `Error` has no results, so its findings cannot be shown gone."""
        result = fx.parse_fixture(KEY, ERROR)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertEqual(_uids(result), ['k8s|payments/Deployment/api|KSV001', 'k8s|payments/Deployment/api|KSV012'])
        errors = [d for d in result.diagnostics if 'could not be scanned' in d]
        self.assertEqual(len(errors), 1, result.diagnostics)
        self.assertIn('1 resource could not be scanned', errors[0])
        self.assertIn('payments/Deployment/worker', errors[0])

    def test_the_error_diagnostic_names_five_resources_and_counts_the_rest(self):
        failed = [_resource('apps', 'Deployment', f'svc-{n}', [], Error='scan error') for n in range(7)]
        for resource in failed:
            del resource['Results']
        result = _parse(_cluster(_resource('apps', 'Deployment', 'ok', [_vulnerable_image()]), *failed))
        self.assertIsNone(result.scan_complete)
        errors = [d for d in result.diagnostics if 'could not be scanned' in d]
        self.assertEqual(len(errors), 1, result.diagnostics)
        self.assertIn('7 resources could not be scanned', errors[0])
        self.assertEqual([n for n in range(7) if f'apps/Deployment/svc-{n}' in errors[0]], [0, 1, 2, 3, 4])
        self.assertIn('2 more', errors[0])
        self.assertEqual(len(result.findings), 1)

    def test_a_cluster_name_alone_proves_nothing(self):
        for report in ({'ClusterName': 'kind-parse12'}, {'ClusterName': 'kind-parse12', 'Resources': []},
                       {'ClusterName': 'kind-parse12', 'Vulnerabilities': [], 'Misconfigurations': []}):
            with self.subTest(report=report):
                result = _parse(report)
                self.assertEqual((result.format_valid, result.scan_complete, result.findings), (True, None, []),
                                 result.diagnostics)

    def test_a_resource_without_results_is_a_clean_resource(self):
        """Trivy omits empty `Results`: a resource it scanned and found nothing in."""
        result = _parse(_cluster({'Namespace': 'payments', 'Kind': 'Service', 'Name': 'api'}))
        self.assertEqual((result.format_valid, result.scan_complete, result.findings), (True, True, []),
                         result.diagnostics)

    def test_parts_trivy_never_writes_so_are_not_complete(self):
        base = _cluster(_resource('payments', 'Deployment', 'api', [_vulnerable_image()]))
        cases = {
            'resource that is not an object': lambda r: r['Resources'].append(5),
            'resource without a kind': lambda r: r['Resources'][0].pop('Kind'),
            'resource with an empty name': lambda r: r['Resources'][0].update(Name=''),
            'kind that is not text': lambda r: r['Resources'][0].update(Kind=['Deployment']),
            'namespace that is not text': lambda r: r['Resources'][0].update(Namespace=7),
            'null Results of a resource': lambda r: r['Resources'][0].update(Results=None),
            'Results that is not a list': lambda r: r['Resources'][0].update(Results={'Target': 'x'}),
            'result that names no target': lambda r: r['Resources'][0]['Results'].append({}),
            'null finding array': lambda r: r['Resources'][0]['Results'][0].update(Vulnerabilities=None),
            'null resource list': lambda r: r.update(Resources=None),
            'cluster name that is not text': lambda r: r.update(ClusterName={'name': 'x'}),
            'metadata that is not a list': lambda r: r['Resources'][0].update(Metadata='x'),
            'error that is not text': lambda r: r['Resources'][0].update(Error=1),
        }
        for label, change in cases.items():
            report = copy.deepcopy(base)
            change(report)
            with self.subTest(label):
                result = _parse(report)
                self.assertIs(result.format_valid, True, result.diagnostics)
                self.assertIsNone(result.scan_complete, result.diagnostics)

    def test_a_resource_list_that_is_not_a_list_is_refused(self):
        for key in ('Resources', 'Findings', 'Vulnerabilities', 'Misconfigurations'):
            for value in (5, 'text', {'Kind': 'Deployment'}):
                with self.subTest(key=key, value=value):
                    raw = json.dumps({'ClusterName': 'kind-parse12', key: value}).encode()
                    result = _parse(raw)
                    self.assertIs(result.format_valid, False)
                    self.assertEqual(result.findings, [])
                    with self.assertRaises(ParseError):
                        _predefined_parsers()[KEY].parse(io.BytesIO(raw), 'k8s.json')

    def test_a_cluster_report_without_its_cluster_name_is_still_refused(self):
        """Trivy always writes `ClusterName`; without it the 0.41 shape would read as image vulnerabilities."""
        report = _load(LEGACY)
        del report['ClusterName']
        result = _parse(report)
        self.assertIs(result.format_valid, False)
        self.assertEqual(result.findings, [])

    def test_an_undecodable_byte_is_not_complete(self):
        raw = fx.read_fixture(KEY, RESOURCES).replace(b'"payments"', b'"pay\xffments"', 1)
        result = _parse(raw)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)


# ---------------------------------------------------------------------------
# Order
# ---------------------------------------------------------------------------

def _shuffled(report, seed):
    """`report` with every resource list, every resource's results and every finding array in another order."""
    rng = random.Random(seed)
    report = copy.deepcopy(report)
    for key in ('Resources', 'Findings', 'Vulnerabilities', 'Misconfigurations'):
        resources = report.get(key)
        if not isinstance(resources, list):
            continue
        rng.shuffle(resources)
        for resource in resources:
            results = resource.get('Results') or []
            rng.shuffle(results)
            for result in results:
                for array in ('Vulnerabilities', 'Misconfigurations', 'Secrets', 'Licenses'):
                    if isinstance(result.get(array), list):
                        rng.shuffle(result[array])
    return report


def _view(result):
    return sorted((f.unique_id_from_tool, f.severity, f.title, f.file_path, f.line or 0, f.cve, f.component_name,
                   f.component_version, tuple(f.tags)) for f in result.findings)


class OrderTest(unittest.TestCase):

    def test_row_order_does_not_change_the_findings_or_the_verdict(self):
        for name in K8S_FIXTURES:
            report = _load(name)
            before = _parse(report, name)
            for seed in range(5):
                with self.subTest(fixture=name, seed=seed):
                    after = _parse(_shuffled(report, seed), name)
                    self.assertEqual((after.format_valid, after.scan_complete),
                                     (before.format_valid, before.scan_complete))
                    self.assertEqual(_view(after), _view(before))


# ---------------------------------------------------------------------------
# Today's image and filesystem reports are read exactly as before
# ---------------------------------------------------------------------------

class ImageReportsUnchangedTest(unittest.TestCase):

    def test_no_image_or_filesystem_fixture_takes_the_kubernetes_branch(self):
        for name in fx.fixture_files(KEY):
            if name in K8S_FIXTURES:
                continue
            with self.subTest(fixture=name):
                self.assertFalse([f for f in fx.parse_fixture(KEY, name).findings
                                  if 'k8s' in f.tags or f.unique_id_from_tool.startswith('k8s|')])

    def test_the_identity_lock_holds_every_image_and_filesystem_fixture(self):
        """PARSE-10: every Trivy fixture that is not a cluster report gives the rows the lock holds, byte for byte."""
        from tests import parser_identity_lock as lock
        golden = lock.load_golden()['fixtures']
        checked = 0
        for name in fx.fixture_files(KEY):
            if name in K8S_FIXTURES:
                continue
            with self.subTest(fixture=name):
                entry, _lines = lock._fixture_entry(KEY, name)
                self.assertEqual(lock.compare_entry(f'{KEY}/{name}', golden[f'{KEY}/{name}'], entry), [])
                checked += 1
        self.assertGreaterEqual(checked, 7)

    def test_the_golden_summaries_of_the_image_samples_hold(self):
        from tests.test_parse_04_real_samples import load_expected, summarise
        for name in fx.fixture_files(KEY):
            if not fx.is_real_sample(name) or name in K8S_FIXTURES:
                continue
            with self.subTest(fixture=name):
                expected = load_expected(KEY, name)
                actual = summarise(fx.parse_fixture(KEY, name))
                self.assertEqual({k: expected[k] for k in actual}, actual)


# ---------------------------------------------------------------------------
# The `rbac` scope word (part 2)
# ---------------------------------------------------------------------------

class RbacScopeTest(unittest.TestCase):

    def test_rbac_is_a_misconfiguration_scope(self):
        self.assertEqual(scan_scope_from_declaration('rbac'), frozenset({CLASS_MISCONFIGURATION}))
        self.assertEqual(scan_scope_from_declaration('vuln,misconfig,secret,rbac'),
                         frozenset({CLASS_VULNERABILITY, CLASS_MISCONFIGURATION, CLASS_SECRET}))
        self.assertEqual(scan_scope_from_declaration('RBAC'), frozenset({CLASS_MISCONFIGURATION}))

    def test_v3_accepts_rbac(self):
        from services.import_v3_service import SCOPE_TOKENS
        self.assertIn('rbac', SCOPE_TOKENS)
        for token in SCOPE_TOKENS:
            with self.subTest(token=token):
                self.assertTrue(scan_scope_from_declaration(token))

    def test_the_openapi_contract_lists_rbac(self):
        from services import api_v3_contract as contract
        schema = contract.openapi()['paths'][contract.IMPORT_PATH]['post']['requestBody']['content'][
            'multipart/form-data']['schema']
        self.assertIn('rbac', schema['properties']['scan_scope']['description'])

    def test_the_ci_recipes_do_not_offer_rbac(self):
        """The recipes run `trivy fs`, whose --scanners has no rbac: a generated job with it would fail."""
        from services import ci_generator as gen
        from services import ci_recipes
        from services.import_v3_service import TRIVY_FS_SCOPE_TOKENS
        self.assertNotIn('rbac', TRIVY_FS_SCOPE_TOKENS)
        scope = next(p for p in ci_recipes.RECIPES[KEY].params if p.kind == 'scope')
        with self.assertRaises(gen.GeneratorError):
            gen._param_value(scope, 'vuln,rbac')
        self.assertEqual(gen._param_value(scope, 'vuln,misconfig'), 'vuln,misconfig')


# ---------------------------------------------------------------------------
# Source classification follows the parser's own tags (open question 3)
# ---------------------------------------------------------------------------

def _source_class(finding, tool=KEY):
    """What the dashboard shows a finding as when nobody has chosen a class (`FindingsService`)."""
    return FindingsService._determine_auto_classification_values(
        test_type=tool, description=finding.description, file_path=finding.file_path,
        component_name=finding.component_name, tags=finding.tags)


def _as_image_report(result):
    """The report `trivy image` writes when this one result is all it found."""
    return {'SchemaVersion': 2, 'ArtifactName': 'twin:1', 'ArtifactType': 'container_image', 'Results': [result]}


def _lang_result(package_type, target, package='examplepkg'):
    return {'Target': target, 'Class': 'lang-pkgs', 'Type': package_type,
            'Vulnerabilities': [{'VulnerabilityID': 'CVE-2024-33333', 'PkgName': package,
                                 'InstalledVersion': '1.0.0', 'Severity': 'HIGH', 'Description': 'Synthetic.'}]}


def _os_result(target=IMAGE_TARGET, description='Synthetic.', package='libexample1', family='debian'):
    return {'Target': target, 'Class': 'os-pkgs', 'Type': family,
            'Vulnerabilities': [{'VulnerabilityID': 'CVE-2024-44444', 'PkgName': package,
                                 'InstalledVersion': '1.2.3-1', 'Severity': 'HIGH', 'Description': description}]}


def _classes_both_ways(result):
    """(class in an image report, class in a cluster report) of the first finding of one result."""
    image = _parse(_as_image_report(result)).findings[0]
    cluster = _parse(_cluster(_resource('apps', 'Deployment', 'api', [result]))).findings[0]
    return _source_class(image), _source_class(cluster)


def _twins(report):
    """[(where, finding in the cluster report, the same finding in an image report)] for every finding of `report`.

    One result at a time: it goes in a resource of its own, and alone in an image report, so the two parses hold the
    same findings in the same order.
    """
    pairs = []
    for key in ('Resources', 'Findings', 'Vulnerabilities', 'Misconfigurations'):
        for resource in report.get(key) or []:
            for number, result in enumerate(resource.get('Results') or []):
                cluster = _parse(_cluster(dict(resource, Results=[result]))).findings
                image = _parse(_as_image_report(result)).findings
                where = f"{key}: {resource.get('Namespace')}/{resource.get('Kind')}/{resource.get('Name')} #{number}"
                assert len(cluster) == len(image), where
                pairs.extend((where, a, b) for a, b in zip(cluster, image))
    return pairs


#: (Trivy `Type`, a `Target` Trivy writes for it in an image report): every language package Trivy names, with the
#: lock file, binary or installed-package target it gives a finding.
LANGUAGE_RESULTS = (
    ('npm', 'app/package-lock.json'), ('yarn', 'app/yarn.lock'), ('pnpm', 'app/pnpm-lock.yaml'),
    ('bun', 'app/bun.lock'), ('node-pkg', 'Node.js'),
    ('pip', 'app/requirements.txt'), ('pipenv', 'app/Pipfile.lock'), ('poetry', 'app/poetry.lock'),
    ('uv', 'app/uv.lock'), ('pylock', 'app/pylock.toml'), ('python-pkg', 'Python'),
    ('jar', 'Java'), ('pom', 'app/pom.xml'), ('gradle', 'app/gradle.lockfile'), ('sbt', 'app/build.sbt.lock'),
    ('nuget', 'app/packages.lock.json'), ('dotnet-core', 'app/app.deps.json'),
    ('gomod', 'app/go.mod'), ('gobinary', 'usr/local/bin/app'),
    ('cargo', 'app/Cargo.lock'), ('rustbinary', 'usr/local/bin/app-rs'),
    ('bundler', 'app/Gemfile.lock'), ('gemspec', 'Ruby'),
    ('composer', 'app/composer.lock'), ('composer-vendor', 'app/vendor/composer/installed.json'),
    ('conan', 'app/conan.lock'), ('cocoapods', 'app/Podfile.lock'), ('swift', 'app/Package.resolved'),
    ('pub', 'app/pubspec.lock'), ('conda-pkg', 'Conda'), ('julia', 'app/Manifest.toml'),
)


class SourceClassificationTest(unittest.TestCase):
    """The parser knows whether a vulnerability is an OS package (`os-package`) or a library (`sca`): it reads
    Trivy's `Class` (before 0.20, which wrote none, the `Type`). The classifier used to guess that again from
    `file_path`, which a cluster report no longer puts the target in: poetry, yarn and gomod were `os` there and
    `package` in an image report, and gobinary the other way round (a `type: gobinary` line in the description)."""

    def test_a_cluster_finding_is_classified_as_its_image_report_twin(self):
        seen = 0
        for name in K8S_FIXTURES:
            for where, cluster, image in _twins(_load(name)):
                with self.subTest(fixture=name, where=where, finding=cluster.title):
                    self.assertEqual(_source_class(cluster), _source_class(image))
                seen += 1
        self.assertGreaterEqual(seen, 40)

    def test_every_language_package_is_a_package_in_an_image_report_and_in_a_cluster_report(self):
        for package_type, target in LANGUAGE_RESULTS:
            with self.subTest(type=package_type, target=target):
                self.assertEqual(_classes_both_ways(_lang_result(package_type, target)), ('package', 'package'))

    def test_an_os_package_is_os_whatever_else_the_finding_says(self):
        """The parser's `os-package` tag beats every hint the inference reads: a package manager named in the
        description, a manifest word in the image name, the image's own name."""
        cases = {
            'description names npm': _os_result(description='A flaw in the npm package manager lets a script run.'),
            'description names cargo': _os_result(description='cargo before 0.80 mishandles a crate index.',
                                                  package='cargo'),
            'image name holds vendor/': _os_result(target='registry.example.test/vendor/api:1.4.2 (debian 12.7)'),
            'image name holds node_modules': _os_result(target='registry.example.test/node_modules-cache:2 (alpine 3.19)',
                                                        family='alpine'),
            'plain debian image': _os_result(),
        }
        for label, result in cases.items():
            with self.subTest(label):
                self.assertEqual(_classes_both_ways(result), ('os', 'os'))

    def test_a_result_without_a_class_is_judged_by_its_type(self):
        """Before Trivy 0.20 (no `Class`), the `Type` tells: an OS family is an OS package (tagged `os-package`, as a
        result of `Class` `os-pkgs` is), a language is a library."""
        vulnerabilities = [{'VulnerabilityID': 'CVE-2019-18276', 'PkgName': 'bash', 'InstalledVersion': '5.0-4',
                            'Severity': 'LOW'}]
        os_result = {'Target': 'debian (debian 10.8)', 'Type': 'debian', 'Vulnerabilities': vulnerabilities}
        lang_result = {'Target': 'Gemfile.lock', 'Type': 'bundler', 'Vulnerabilities': vulnerabilities}
        image = _parse(_as_image_report(os_result)).findings[0]
        self.assertEqual(image.tags, ['trivy', 'os-package'])
        self.assertEqual(_source_class(image), 'os')
        library = _parse(_as_image_report(lang_result)).findings[0]
        self.assertEqual(library.tags[:2], ['trivy', 'sca'])
        self.assertEqual(_source_class(library), 'package')

    def test_a_finding_stored_before_the_os_package_tag_is_still_an_os_package(self):
        """The tag is written at import. Until the parser learned `os-package` every Trivy vulnerability was `sca`,
        and a reimport adds `os-package` to what a finding has: neither stored shape is read as a library."""
        for tags in (['trivy', 'sca'], ['trivy', 'sca', 'os-package']):
            with self.subTest(tags=tags):
                stored = FindingsService._determine_auto_classification_values(
                    test_type=KEY, description='Synthetic.', file_path='debian (debian 10.8)',
                    component_name='bash', tags=tags)
                self.assertEqual(stored, 'os')

    def test_every_trivy_fixture_finding_follows_its_tags(self):
        """Every finding of every Trivy fixture (image, filesystem, cluster): `os-package` is os, `sca` is package,
        secrets and licences are what their tags say, and a misconfiguration has no class of its own (os, as ever)."""
        wrong, counted = [], set()
        for name in fx.fixture_files(KEY):
            for finding in fx.parse_fixture(KEY, name).findings:
                tags = set(finding.tags)
                if 'license' in tags:
                    expected = 'license'
                elif 'secret' in tags:
                    expected = 'secret'
                elif 'os-package' in tags:
                    expected = 'os'
                elif 'sca' in tags:
                    expected = 'package'
                else:
                    expected = 'os'
                got = _source_class(finding)
                counted.add(expected)
                if got != expected:
                    wrong.append((name, finding.unique_id_from_tool, got, expected))
        self.assertEqual(wrong, [], wrong[:5])
        self.assertEqual(counted, {'os', 'package', 'secret'})

    def test_the_tags_are_read_for_the_listed_parsers_only(self):
        """A finding of a listed parser (`_TAG_VERDICT_PARSERS`: Trivy, CycloneDX, Grype, GitLab) is `os` when it is
        tagged `os-package` and `package` when it is tagged `sca`; no other parser's finding is classified differently
        for carrying `sca` or `os-package` (OSV's `sca` also stands for a distribution's packages: not read yet)."""
        from dataclasses import replace
        from services.findings_service import _TAG_VERDICT_PARSERS
        from tests import parser_identity_lock as lock
        read, unread, wrong, moved = Counter(), 0, [], []
        for folder in lock.fixture_folders():
            for name in fx.fixture_files(folder):
                for finding in lock.registry()[folder].parse_report(fx.open_fixture(folder, name), name).findings:
                    tags = set(finding.tags)
                    if not {'sca', 'os-package'} & tags:
                        continue
                    listed = [parser for parser in _TAG_VERDICT_PARSERS if parser in tags]
                    if listed:
                        kind = 'package' if 'sca' in tags else 'os'
                        read[(listed[0], kind)] += 1
                        if 'license' not in tags and 'secret' not in tags and _source_class(finding, folder) != kind:
                            wrong.append((folder, name, finding.unique_id_from_tool))
                        continue
                    unread += 1
                    bare = replace(finding, tags=[t for t in finding.tags if t not in ('sca', 'os-package')])
                    if _source_class(finding, folder) != _source_class(bare, folder):
                        moved.append((folder, name, finding.unique_id_from_tool))
        self.assertEqual(wrong, [], wrong[:5])
        self.assertEqual(moved, [], moved[:5])
        self.assertGreater(unread, 100)
        # every listed parser has findings of both kinds in the fixtures, so both directions are exercised
        for parser in _TAG_VERDICT_PARSERS:
            for kind in ('os', 'package'):
                with self.subTest(parser=parser, kind=kind):
                    self.assertGreater(read[(parser, kind)], 0)

    def test_a_stored_os_package_with_both_tags_reads_os_for_every_listed_parser(self):
        """The shape a reimport leaves on a stored OS package: an older parser's `sca` beside the `os-package` of today
        (the import adds the new tags and removes none). Every OS package of every fixture of the listed parsers, with
        its real description, path and component, is an OS package in that shape too: `os-package` is read first."""
        from dataclasses import replace
        from services.findings_service import _TAG_VERDICT_PARSERS
        from tests import parser_identity_lock as lock
        seen, wrong = Counter(), []
        for folder in lock.fixture_folders():
            for name in fx.fixture_files(folder):
                for finding in lock.registry()[folder].parse_report(fx.open_fixture(folder, name), name).findings:
                    tags = set(finding.tags)
                    listed = [parser for parser in _TAG_VERDICT_PARSERS if parser in tags]
                    if not listed or 'os-package' not in tags or {'license', 'secret'} & tags:
                        continue
                    stored = [t for t in finding.tags if t != 'os-package'] + ['sca', 'os-package']
                    seen[listed[0]] += 1
                    if _source_class(replace(finding, tags=stored), folder) != 'os':
                        wrong.append((folder, name, finding.unique_id_from_tool))
        self.assertEqual(wrong, [], wrong[:5])
        for parser in _TAG_VERDICT_PARSERS:
            with self.subTest(parser=parser):
                self.assertGreater(seen[parser], 0)

    def test_no_parser_writes_both_tags_on_one_finding(self):
        """`sca` and `os-package` are exclusive when a parser writes them: the OWASP dependency filter counts a
        finding that has both as a library, so a parser that wrote both would count an OS package under the wrong
        row. (A stored finding gets both only when a reimport adds one tag to the other.)"""
        from tests import parser_identity_lock as lock
        both, counted = [], 0
        for folder in lock.fixture_folders():
            for name in fx.fixture_files(folder):
                for finding in lock.registry()[folder].parse_report(fx.open_fixture(folder, name), name).findings:
                    if 'os-package' in finding.tags:
                        counted += 1
                    if {'sca', 'os-package'} <= set(finding.tags):
                        both.append((folder, name, finding.unique_id_from_tool))
        self.assertEqual(both, [], both[:5])
        self.assertGreater(counted, 30)


# ---------------------------------------------------------------------------
# What an undeclared cluster run is read to have scanned (open question 2)
# ---------------------------------------------------------------------------

def _config_result(kind, name, *checks):
    result = {'Target': f'{kind}/{name}', 'Class': 'config', 'Type': 'kubernetes',
              'MisconfSummary': {'Successes': 1, 'Failures': len(checks)}}
    if checks:
        result['Misconfigurations'] = [{'ID': check, 'Title': f'Check {check}', 'Severity': 'MEDIUM'}
                                       for check in checks]
    return result


def _without_images(report):
    """The same cluster as `trivy k8s --skip-images` (or `--scanners misconfig,rbac`) reports it: every resource is
    still there, but only its manifest's results are."""
    report = copy.deepcopy(report)
    for resource in report['Resources']:
        if 'Results' in resource:
            resource['Results'] = [r for r in resource['Results'] if r.get('Class') == 'config']
            if not resource['Results']:
                del resource['Results']
    return report


class ScopeInferenceTest(unittest.TestCase):
    """A v2 upload sends no `scan_scope`, so the report itself says what it may close. An image report is read as
    Trivy's default run (`vuln,secret`); a cluster report is too only when an image was scanned, else a
    `--skip-images` or misconfig-only run reads as a default one and closes the vulnerabilities it never looked for."""

    def test_a_cluster_with_image_results_claims_vulnerabilities(self):
        for name in (RESOURCES, CLEAN, LEGACY):
            with self.subTest(name):
                result = fx.parse_fixture(KEY, name)
                self.assertTrue(result.may_close_old, result.diagnostics)
                self.assertEqual(result.scanned_classes,
                                 frozenset({CLASS_VULNERABILITY, CLASS_SECRET, CLASS_MISCONFIGURATION}))

    def test_every_package_result_of_an_image_counts(self):
        """A clean image still lists its packages (`Packages`, no `Vulnerabilities`): the image was scanned."""
        for label, result in (
                ('OS packages, none vulnerable', {'Target': IMAGE_TARGET, 'Class': 'os-pkgs', 'Type': 'debian'}),
                ('a language binary, none vulnerable', {'Target': 'app', 'Class': 'lang-pkgs', 'Type': 'gobinary'}),
                ('a vulnerable image', _vulnerable_image())):
            with self.subTest(label):
                parsed = _parse(_cluster(_resource('payments', 'Deployment', 'api', [result]),
                                         _resource('payments', 'Deployment', 'api',
                                                   [_config_result('Deployment', 'api', 'KSV001')])))
                self.assertTrue(parsed.may_close_old, parsed.diagnostics)
                self.assertIn(CLASS_VULNERABILITY, parsed.scanned_classes)

    def test_a_cluster_without_image_results_does_not_claim_vulnerabilities(self):
        skipped = _without_images(_load(RESOURCES))
        self.assertFalse([r for res in skipped['Resources'] for r in res.get('Results', [])
                          if r.get('Class') != 'config'])
        result = _parse(skipped)
        self.assertTrue(result.may_close_old, result.diagnostics)
        self.assertNotIn(CLASS_VULNERABILITY, result.scanned_classes)
        self.assertIn(CLASS_MISCONFIGURATION, result.scanned_classes)

    def test_a_misconfiguration_only_report_does_not_claim_vulnerabilities(self):
        report = _cluster(_resource('payments', 'Deployment', 'api', [_config_result('Deployment', 'api', 'KSV001')]),
                          _resource('payments', 'Role', 'reader', [_config_result('Role', 'reader')]))
        result = _parse(report)
        self.assertTrue(result.may_close_old, result.diagnostics)
        self.assertNotIn(CLASS_VULNERABILITY, result.scanned_classes)
        self.assertIn(CLASS_MISCONFIGURATION, result.scanned_classes)

    def test_a_secret_only_image_run_does_not_claim_vulnerabilities(self):
        """`--scanners secret` scans the images and lists no packages: a secret result is not a package result."""
        secret = {'Target': '/app/.env', 'Class': 'secret', 'Secrets': [
            {'RuleID': 'aws-access-key-id', 'Title': 'AWS Access Key ID', 'Severity': 'CRITICAL', 'StartLine': 3}]}
        result = _parse(_cluster(_resource('payments', 'Deployment', 'api', [secret])))
        self.assertTrue(result.may_close_old, result.diagnostics)
        self.assertNotIn(CLASS_VULNERABILITY, result.scanned_classes)
        self.assertIn(CLASS_SECRET, result.scanned_classes)

    def test_an_image_report_is_still_read_as_a_default_run(self):
        """Only a cluster report changes: an image or filesystem report names no image results and still claims."""
        clean = {'SchemaVersion': 2, 'ArtifactName': 'app:1', 'ArtifactType': 'container_image', 'Results': None}
        self.assertEqual(_parse(clean).scanned_classes, frozenset({CLASS_VULNERABILITY, CLASS_SECRET}))
        config_only = _as_image_report(_config_result('Deployment', 'api', 'KSV001'))
        self.assertIn(CLASS_VULNERABILITY, _parse(config_only).scanned_classes)


if __name__ == '__main__':
    unittest.main()
