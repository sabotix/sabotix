"""PARSE-12-F1: the Trivy Kubernetes parser against real `trivy k8s` output.

The hand-made fixtures of PARSE-12 were built from Trivy's report structures. These two come from a real run
(Trivy 0.74.0 against a throwaway `kind` v0.30.0 cluster, Kubernetes v1.34.0; recorded in
`tests/fixtures/parsers/THIRD_PARTY.md`), trimmed to what the tests need:

* `run-trivy-0.74.0-kind-k8s.json`: the default scanners (`vuln,misconfig,secret,rbac`), images scanned. A workload
  whose image holds a fake secret, an alpine and a debian image, Go binaries (CoreDNS, the API server's pod), and the
  cluster's own components.
* `run-trivy-0.74.0-kind-k8s-skip-images.json`: the same cluster with `--skip-images`, plus a ConfigMap and a
  Deployment whose manifest holds a fake secret.

What the real output showed (open questions 3 and 4 of the plan's second follow-up round):

1. The cluster's own components (kinds `Cluster`, `ControlPlaneComponents`, `NodeComponents`) are `Class: lang-pkgs`
   results, and a `--skip-images` run still writes them. They are not an image, so they must not make the report claim
   `vulnerability` (the run would then close every image vulnerability it never looked for).
2. `secret` is not an image-only scanner: Trivy scans the manifest of a ConfigMap or a workload for secrets too, with
   or without `--skip-images`. `secret` therefore stays in the default scope of a cluster report without image results.
3. Such a manifest secret's `Target` is the temporary file Trivy wrote, `<ns>-<Kind>-<name>-<digits>.yaml`, with
   digits that change every run. Left in the identity it made every re-import a new finding.

Pure Python: no database.
"""
import copy
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers import _predefined_parsers  # noqa: E402
from services.parsers.base import CLASS_MISCONFIGURATION, CLASS_SECRET, CLASS_VULNERABILITY  # noqa: E402
from tests import parser_fixtures as fx  # noqa: E402

KEY = 'Trivy Scan'
FULL = 'run-trivy-0.74.0-kind-k8s.json'
SKIP_IMAGES = 'run-trivy-0.74.0-kind-k8s-skip-images.json'
INFRA_KINDS = ('Cluster', 'ControlPlaneComponents', 'NodeComponents')


def _load(name):
    return json.loads(fx.read_fixture(KEY, name))


def _parse(report):
    return _predefined_parsers()[KEY].parse_report(io.BytesIO(json.dumps(report).encode()), 'k8s.json')


def _uids(result):
    return {f.unique_id_from_tool for f in result.findings}


def _by_uid(result):
    return {f.unique_id_from_tool: f for f in result.findings}


def _results(report, kind=None):
    return [(res, x) for res in report['Resources'] for x in res.get('Results', []) if kind is None or res['Kind'] == kind]


class RealFullRunTest(unittest.TestCase):
    """Default scanners, images scanned."""

    def test_report_is_read_complete_and_claims_the_default_scope(self):
        result = fx.parse_fixture(KEY, FULL)
        self.assertEqual((result.format_valid, result.scan_complete), (True, True), result.diagnostics)
        self.assertTrue(result.may_close_old)
        self.assertEqual(result.scanned_classes,
                         frozenset({CLASS_VULNERABILITY, CLASS_SECRET, CLASS_MISCONFIGURATION}))
        self.assertEqual(len(result.findings), 28)
        self.assertEqual(len(_uids(result)), 28, 'two findings share an identity')

    def test_the_real_secret_results_have_no_type_and_are_found_in_the_image(self):
        report = _load(FULL)
        secrets = [x for _, x in _results(report) if x['Class'] == 'secret']
        self.assertEqual(len(secrets), 3)
        self.assertTrue(all('Type' not in x and 'Packages' not in x for x in secrets))
        found = _by_uid(_parse(report))
        # a file in the image, and the image's own config (Target is the image reference)
        self.assertEqual(
            sorted(uid for uid, f in found.items() if 'secret' in f.tags),
            ['k8s|demo/Deployment/leaky|/root/fake-token.txt|github-pat|1',
             'k8s|demo/Deployment/leaky|/srv-fake.env|aws-access-key-id|1',
             'k8s|demo/Deployment/leaky|/srv-fake.env|aws-secret-access-key|2',
             'k8s|demo/Deployment/leaky|parse12-secret|github-pat|18'])
        aws = found['k8s|demo/Deployment/leaky|/srv-fake.env|aws-access-key-id|1']
        self.assertEqual((aws.severity, aws.file_path, aws.line), ('Critical', 'demo/Deployment/leaky', 1))
        self.assertEqual(aws.tags, ['trivy', 'secret', 'k8s', 'k8s-namespace:demo', 'k8s-kind:Deployment'])
        self.assertIn('Scanned target: /srv-fake.env.', aws.description)

    def test_language_packages_of_a_workload_image(self):
        """CoreDNS and the API server pod: `Class: lang-pkgs`, `Type: gobinary`, a target per binary."""
        found = _by_uid(fx.parse_fixture(KEY, FULL))
        coredns = found['k8s|kube-system/Deployment/coredns|coredns|CVE-2023-28452|github.com/coredns/coredns']
        self.assertEqual((coredns.severity, coredns.component_name, coredns.cve), ('High', 'github.com/coredns/coredns',
                                                                                  'CVE-2023-28452'))
        self.assertIn('ecosystem:go', coredns.tags)
        self.assertIn('sca', coredns.tags)
        pod = 'k8s|kube-system/Pod/kube-apiserver-parse12-control-plane|'
        self.assertIn(pod + 'usr/local/bin/kube-apiserver|CVE-2026-35469|github.com/moby/spdystream', found)
        self.assertIn(pod + 'go-runner|CVE-2025-68121|stdlib', found)
        self.assertEqual(found[pod + 'go-runner|CVE-2025-68121|stdlib'].severity, 'Critical')

    def test_os_packages_keep_their_os_package_tag(self):
        found = _by_uid(fx.parse_fixture(KEY, FULL))
        apt = found['k8s|demo/Deployment/cache|redis (debian 12.15)|CVE-2011-3374|apt']
        self.assertIn('os-package', apt.tags)
        self.assertNotIn('sca', apt.tags)

    def test_the_clusters_own_components_are_findings_on_their_resource(self):
        """`Class: lang-pkgs`, `Type: kubernetes`; the resource name holds `/` (`k8s.io/apiserver`)."""
        found = _by_uid(fx.parse_fixture(KEY, FULL))
        api = found['k8s|kube-system/ControlPlaneComponents/k8s.io/apiserver|'
                    'ControlPlaneComponents/k8s.io/apiserver|CVE-2024-7598|k8s.io/apiserver']
        self.assertEqual((api.severity, api.component_name, api.component_version),
                         ('Low', 'k8s.io/apiserver', 'v1.34.0'))
        self.assertEqual(api.file_path, 'kube-system/ControlPlaneComponents/k8s.io/apiserver')
        self.assertIn('k8s-kind:ControlPlaneComponents', api.tags)
        # cluster-scoped: no namespace in the identity or the tags
        cluster = found['k8s|Cluster/k8s.io/kubernetes|Cluster/k8s.io/kubernetes|CVE-2025-1767|k8s.io/kubernetes']
        self.assertEqual(cluster.file_path, 'Cluster/k8s.io/kubernetes')
        self.assertEqual(cluster.tags, ['trivy', 'sca', 'k8s', 'k8s-kind:Cluster'])

    def test_identities_are_free_of_anything_that_changes_between_runs(self):
        """No temporary file name and no pod hash: a re-import of the same cluster must find the same findings."""
        for name in (FULL, SKIP_IMAGES):
            for uid in _uids(fx.parse_fixture(KEY, name)):
                self.assertNotRegex(uid, r'-\d{6,}\.ya?ml', uid)


class RealSkipImagesRunTest(unittest.TestCase):
    """`--skip-images`: workload images are not scanned, but the cluster's components and every manifest are."""

    def test_the_run_still_writes_lang_pkgs_results_for_the_cluster_components(self):
        """The reason `_is_image_result` has to know the kind: these results look exactly like image results."""
        report = _load(SKIP_IMAGES)
        lang = [(res['Kind'], x['Type']) for res, x in _results(report) if x['Class'] == 'lang-pkgs']
        self.assertTrue(lang)
        self.assertTrue({kind for kind, _ in lang} <= set(INFRA_KINDS), lang)
        self.assertEqual(sorted({kind for kind, _ in lang}), sorted(INFRA_KINDS))
        self.assertFalse([x for _, x in _results(report) if x['Class'] == 'os-pkgs'])

    def test_it_does_not_claim_vulnerabilities_but_keeps_secret_and_misconfig(self):
        result = fx.parse_fixture(KEY, SKIP_IMAGES)
        self.assertEqual((result.format_valid, result.scan_complete), (True, True), result.diagnostics)
        self.assertTrue(result.may_close_old)
        self.assertEqual(result.scanned_classes, frozenset({CLASS_SECRET, CLASS_MISCONFIGURATION}))

    def test_component_vulnerabilities_are_still_findings(self):
        found = _uids(fx.parse_fixture(KEY, SKIP_IMAGES))
        self.assertIn('k8s|kube-system/ControlPlaneComponents/k8s.io/apiserver|'
                      'ControlPlaneComponents/k8s.io/apiserver|CVE-2024-7598|k8s.io/apiserver', found)

    def test_a_workload_image_result_beside_the_components_claims_vulnerabilities_again(self):
        report = _load(SKIP_IMAGES)
        report['Resources'].append({'Namespace': 'demo', 'Kind': 'Deployment', 'Name': 'web', 'Results': [
            {'Target': 'nginx (debian 12.15)', 'Class': 'os-pkgs', 'Type': 'debian'}]})
        result = _parse(report)
        self.assertIn(CLASS_VULNERABILITY, result.scanned_classes)

    def test_secrets_in_a_manifest_are_found_with_or_without_images(self):
        """Trivy scans the ConfigMap's data and the container env values: `secret` is not an image-only class."""
        report = _load(SKIP_IMAGES)
        secrets = {res['Name']: x for res, x in _results(report) if x['Class'] == 'secret'}
        self.assertEqual(sorted(secrets), ['envleak', 'leaky-cm'])
        found = _by_uid(_parse(report))
        for uid in ('k8s|demo/ConfigMap/leaky-cm|aws-access-key-id|3',
                    'k8s|demo/ConfigMap/leaky-cm|github-pat|4',
                    'k8s|demo/Deployment/envleak|aws-access-key-id|36',
                    'k8s|demo/Deployment/envleak|github-pat|34'):
            self.assertIn(uid, found)
            self.assertEqual(found[uid].severity, 'Critical')
        cm = found['k8s|demo/ConfigMap/leaky-cm|aws-access-key-id|3']
        self.assertEqual(cm.file_path, 'demo/ConfigMap/leaky-cm')
        self.assertEqual(cm.line, 3)
        self.assertNotIn('Scanned target', cm.description)

    def test_the_manifest_secret_identity_survives_another_run(self):
        """The temporary file's digits changed between two real runs (`-3207689680.yaml`, `-640718316.yaml`)."""
        report = _load(SKIP_IMAGES)
        before = _uids(_parse(report))
        again = copy.deepcopy(report)
        renamed = 0
        for _, x in _results(again):
            if x['Class'] == 'secret':
                x['Target'] = x['Target'].rsplit('-', 1)[0] + '-1234567890.yaml'
                renamed += 1
        self.assertEqual(renamed, 2)
        self.assertEqual(_uids(_parse(again)), before)


class ManifestSecretTargetTest(unittest.TestCase):
    """Only Trivy's own temporary manifest name is dropped from a secret's identity."""

    @staticmethod
    def _secret(target):
        return {'Target': target, 'Class': 'secret', 'Secrets': [
            {'RuleID': 'aws-access-key-id', 'Title': 'AWS Access Key ID', 'Severity': 'CRITICAL', 'StartLine': 7}]}

    def _uid_of(self, namespace, kind, name, target):
        resource = {'Kind': kind, 'Name': name, 'Results': [self._secret(target)]}
        if namespace:
            resource['Namespace'] = namespace
        result = _parse({'ClusterName': 'c', 'Resources': [resource]})
        (uid,) = _uids(result)
        return uid

    def test_a_namespaced_manifest(self):
        self.assertEqual(self._uid_of('demo', 'ConfigMap', 'leaky-cm', 'demo-ConfigMap-leaky-cm-640718316.yaml'),
                         'k8s|demo/ConfigMap/leaky-cm|aws-access-key-id|7')

    def test_a_cluster_scoped_manifest_has_no_namespace_in_its_file_name(self):
        self.assertEqual(self._uid_of(None, 'ClusterRole', 'wide-open', 'ClusterRole-wide-open-42.yaml'),
                         'k8s|ClusterRole/wide-open|aws-access-key-id|7')

    def test_another_resources_manifest_or_a_file_in_an_image_stays_in_the_identity(self):
        self.assertEqual(self._uid_of('demo', 'ConfigMap', 'a', 'demo-ConfigMap-b-1.yaml'),
                         'k8s|demo/ConfigMap/a|demo-ConfigMap-b-1.yaml|aws-access-key-id|7')
        self.assertEqual(self._uid_of('demo', 'Deployment', 'api', '/app/.env'),
                         'k8s|demo/Deployment/api|/app/.env|aws-access-key-id|7')
        # no digits: not Trivy's temporary name
        self.assertEqual(self._uid_of('demo', 'ConfigMap', 'a', 'demo-ConfigMap-a-x.yaml'),
                         'k8s|demo/ConfigMap/a|demo-ConfigMap-a-x.yaml|aws-access-key-id|7')

    def test_an_image_report_is_not_touched(self):
        """No resource: the target stays, whatever it looks like."""
        report = {'SchemaVersion': 2, 'ArtifactName': 'x', 'ArtifactType': 'container_image',
                  'Results': [self._secret('demo-ConfigMap-a-1.yaml')]}
        result = _predefined_parsers()[KEY].parse_report(io.BytesIO(json.dumps(report).encode()), 'img.json')
        self.assertEqual(_uids(result), {'demo-ConfigMap-a-1.yaml|aws-access-key-id|7'})


class InfraKindsOnlyTest(unittest.TestCase):

    def test_components_alone_do_not_make_an_image_result(self):
        report = {'ClusterName': 'c', 'Resources': [
            {'Kind': 'Cluster', 'Name': 'k8s.io/kubernetes', 'Results': [
                {'Target': 'Cluster/k8s.io/kubernetes', 'Class': 'lang-pkgs', 'Type': 'kubernetes'}]},
            {'Namespace': 'demo', 'Kind': 'Role', 'Name': 'r', 'Results': [
                {'Target': 'Role/r', 'Class': 'config', 'Type': 'kubernetes', 'MisconfSummary': {'Successes': 1}}]}]}
        result = _parse(report)
        self.assertTrue(result.may_close_old)
        self.assertNotIn(CLASS_VULNERABILITY, result.scanned_classes)

    def test_a_workload_named_like_a_component_is_still_a_workload(self):
        """The kinds decide, not the names: a Deployment called `Cluster` with a language result is an image."""
        report = {'ClusterName': 'c', 'Resources': [
            {'Namespace': 'demo', 'Kind': 'Deployment', 'Name': 'Cluster', 'Results': [
                {'Target': 'app', 'Class': 'lang-pkgs', 'Type': 'gobinary'}]}]}
        self.assertIn(CLASS_VULNERABILITY, _parse(report).scanned_classes)


if __name__ == '__main__':
    unittest.main()
