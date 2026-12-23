import re
from typing import List

from services.advisory_identity import normalize_ghsa_id
from . import ParseError
from .base import (
    BaseScanParser, ParsedFinding, parse_purl, _PURL_TYPE_TO_ECOSYSTEM, _TRIVY_TYPE_TO_ECOSYSTEM, _printable,
    load_json_report_counted, list_value, note_unreadable, cvss_score_value, object_value, objects_in,
    with_undecodable, without_wrong_types,
    CLASS_VULNERABILITY, CLASS_LICENSE, CLASS_SECRET, CLASS_MISCONFIGURATION,
    COVERAGE_SCANNED_CLASSES,
)
from . import scan_meta
from .fields import load_json_lenient, package_tags
from services.os_identity import (
    TRIVY_OS_FAMILIES, normalize_family, normalize_release, normalize_vendor_status, os_from_purl, os_from_target,
)
from services.advisory_ecosystems import os_ecosystem
from services.runtime_components import os_entry, os_package_version, os_package_version_from_purl
from .severity_words import SeverityWords

#: Trivy's severity words (trivy-db: UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL). A word
#: this table does not know reads as a missing one, and is counted (PARSE-05):
#: Info, or High for a secret. It used to read as Medium, a guess.
_SEVERITY = SeverityWords('TrivyParser', {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'info': 'Info',
    'unknown': 'Info', 'negligible': 'Info',
})


def _severity(item: dict, tally, default: str = 'Info') -> str:
    """The severity of one Trivy result entry; `default` when it has none or one the table does not know."""
    if 'Severity' not in item:
        return default
    severity = _SEVERITY.lookup(item['Severity'])
    if severity is None:
        tally.miss(item['Severity'])
        return default
    return severity

# Trivy's "Target" for an image scan is the full image reference, e.g.
# "registry.example.com/app:a1b2c3d4 (ubuntu 24.04)" — when a CI pipeline
# builds a fresh image per commit (tag = commit hash / build id), that tag
# changes on every scan even though the underlying OS/package vulnerability
# didn't. Used raw in a dedup key, this makes every reimport look "new" and
# closes+recreates the same findings on every build. Stripped only for the
# dedup key; file_path keeps the untouched raw target for display.
_IMAGE_TAG_RE = re.compile(r':[A-Za-z0-9_.\-]+(?=\s*(\(|$))')


def _dedup_target(target: str) -> str:
    return _IMAGE_TAG_RE.sub('', target, count=1)


def _is_target_result(entry):
    """Is `entry` a Trivy per-target result?

    Trivy names every target it scanned (`Target`, and normally `Type` and/or
    `Class`) and reports its findings in one of the result arrays — present and
    empty for a clean target. An object carrying neither identity nor a result
    array says nothing about anything having been scanned.
    """
    if not isinstance(entry, dict):
        return False
    identified = bool(entry.get('Target')) or bool(entry.get('Type')) or bool(entry.get('Class'))
    reports = any(key in entry for key in _TARGET_RESULT_ARRAYS)
    if not reports and entry.get('Target') and \
            str(entry.get('Class') or '').strip().lower() in _LICENSE_RESULT_CLASSES:
        # Real `--license-full` output (Trivy 0.68) writes the file-licence
        # target as {"Target": "Loose File License(s)", "Class": "license-file"}
        # with no array when it found nothing: a scanned target, not a stub.
        return True
    if not reports and all(_named(entry.get(key)) for key in ('Target', 'Class', 'Type')):
        # Trivy omits empty arrays, so a scanned-and-clean target is exactly
        # {"Target", "Class", "Type"} (DefectDojo's scheme_2_no_vuln.json is real
        # output). All three must be named; anything less stays a stub
        # (PARSE-04, organizer decision D1).
        return True
    return identified and reports


def _named(value):
    return isinstance(value, str) and bool(value.strip())


def _is_kubernetes_report(data):
    """`trivy k8s --format json` (PARSE-12): Trivy writes `ClusterName` in every cluster report and in no image,
    filesystem or repository report."""
    return 'ClusterName' in data


def _is_unnamed_cluster_report(data):
    """The shape of a `trivy k8s` report before 0.42 (resources with `Kind` and `Results` under `Vulnerabilities`)
    without its `ClusterName`, which Trivy always writes. Read as an image report, every resource would become a
    vulnerability, so it is refused (PARSE-04, D2)."""
    items = data.get('Vulnerabilities')
    return isinstance(items, list) and any(
        isinstance(item, dict) and 'Kind' in item and 'Results' in item for item in items)


#: What a report in that shape is refused with.
UNNAMED_CLUSTER_REPORT = ('Kubernetes resources (Kind, Results) without ClusterName: not a trivy k8s report Trivy '
                          'writes; upload the report as trivy k8s wrote it')

#: The resource lists of a `trivy k8s` report (PARSE-12), read in this order whatever order the file has. Trivy's
#: pkg/k8s/report: `Resources` since 0.42 (`--report all`, the default); `Findings` with `--report summary`;
#: `Vulnerabilities` and `Misconfigurations` up to 0.41. A resource is {Namespace, Kind, Name, Metadata, Results,
#: Error}; its `Results` are the results of an image or filesystem report. Every list is omitted when empty.
K8S_RESOURCE_LISTS = ('Resources', 'Findings', 'Vulnerabilities', 'Misconfigurations')

#: The `--report summary` list. The summary leaves out every resource it found nothing in, which includes every
#: resource Trivy could not scan (a resource with `Error` has no results), so it never shows that a finding is gone
#: (K5 (a): read, never closes).
K8S_SUMMARY_LIST = 'Findings'
K8S_SUMMARY_DIAGNOSTIC = ('summary report cannot close findings: trivy k8s --report summary leaves out every '
                          'resource it found nothing in and every resource it could not scan; upload --report all '
                          '(the default) to close')

#: How many resources a diagnostic names, and how many images a finding's description lists.
_K8S_NAMED = 5
_K8S_IMAGES = 5
_K8S_NAME_CHARS = 120


def _is_resource(entry):
    """Is `entry` a `trivy k8s` resource? Trivy writes `Kind` and `Name` for every one, and `Namespace` as text or
    not at all (a cluster-scoped resource: ClusterRole, NodeInfo)."""
    return (isinstance(entry, dict) and _named(entry.get('Kind')) and _named(entry.get('Name'))
            and (entry.get('Namespace') is None or isinstance(entry.get('Namespace'), str)))


def _resource_failed(entry):
    """Whether Trivy reported it could not scan this resource. Any `Error` other than none or empty counts, a value
    of another type too: it is not a resource that was scanned."""
    error = entry.get('Error')
    return error is not None and error != ''


def _resource_location(namespace, kind, name):
    """`<namespace>/<kind>/<name>`, or `<kind>/<name>` for a cluster-scoped resource: a finding's `file_path`, and
    the resource part of its identity. A workload's name holds no `/`, so the two forms do not meet there. Trivy's own
    component resources do (real 0.74 output: kind `Cluster`, name `k8s.io/kubernetes`), but their kinds are not
    namespaced kinds a person creates, so the forms still cannot name one resource twice."""
    return f'{namespace}/{kind}/{name}' if namespace else f'{kind}/{name}'


def _named_resource(entry):
    return _printable(_resource_location(entry.get('Namespace') or '', entry.get('Kind'), entry.get('Name')),
                      _K8S_NAME_CHARS)


def _listed(names):
    shown = ', '.join(names[:_K8S_NAMED])
    more = len(names) - _K8S_NAMED
    return shown + (f' and {more} more' if more > 0 else '')


class _K8sResource:
    """Where a `trivy k8s` resource's findings are (PARSE-12).

    K1 (a): the cluster is one Project and its Environment, so the resource (namespace, kind, name) goes into every
    finding's identity, location and tags. K3 (a): the cluster name only goes into the description. K6 (a): the
    resource is part of the identity, so an image two workloads run gives each workload its own finding.
    """

    def __init__(self, namespace, kind, name, cluster, images):
        self.namespace = namespace
        self.kind = kind
        self.name = name
        self.cluster = cluster
        self.images = images

    @property
    def location(self):
        return _resource_location(self.namespace, self.kind, self.name)

    def tags(self):
        return (['k8s'] + ([f'k8s-namespace:{self.namespace}'] if self.namespace else [])
                + ([f'k8s-kind:{self.kind}'] if self.kind else []))

    def is_own_manifest(self, target):
        """Is `target` this resource's own manifest? Trivy names a config result after the resource (`Kind/Name`), and
        a secret result after the temporary file it wrote the manifest to (`<namespace>-<Kind>-<name>-<digits>.yaml`,
        no namespace for a cluster-scoped resource). The digits differ on every run (real `trivy k8s` 0.74: the same
        ConfigMap was `...-3207689680.yaml` and `...-640718316.yaml` two runs apart), so that target cannot be part of
        a finding's identity."""
        if target == f'{self.kind}/{self.name}':
            return True
        prefix = f'{self.namespace}-' if self.namespace else ''
        return re.fullmatch(re.escape(f'{prefix}{self.kind}-{self.name}-') + r'\d+\.ya?ml', target) is not None

    def dress(self, finding, target, result_identity, result_type=''):
        """`finding`, read from one of this resource's results, placed on the resource.

        `result_identity` is what identifies the finding within the resource: the identity an image or filesystem
        report gives it (the tag-less target, the id and the package, the secret's file and line, the licence), and
        for a misconfiguration of the resource's own manifest only its check id: that target is the resource itself.
        """
        finding.unique_id_from_tool = f'k8s|{self.location}|{result_identity}'
        finding.file_path = self.location
        finding.tags = list(finding.tags) + self.tags()
        context = [f'Kubernetes resource: {self.location}'
                   + (f' in cluster {self.cluster}' if self.cluster else '') + '.']
        if target and not self.is_own_manifest(target):
            context.append('Scanned target' + (f' (type: {result_type})' if result_type else '') + f': {target}.')
        if self.images:
            context.append('Image: ' + ', '.join(self.images) + '.')
        finding.description = '\n\n'.join(part for part in (finding.description or '', '\n'.join(context)) if part)
        return finding


def _resource_images(metadata, where):
    """The image references a resource's `Metadata` names: its `RepoDigests`, else its `RepoTags` (an image built
    in the cluster may have no digest). A resource of a config result has an empty image config and names none."""
    digests, tags = [], []
    for index, entry in objects_in(list_value(metadata, where), where):
        at = f'{where}[{index}]'
        entry = without_wrong_types(entry, at, arrays=('RepoDigests', 'RepoTags'))
        for key, found in (('RepoDigests', digests), ('RepoTags', tags)):
            for position, value in enumerate(entry.get(key) or []):
                if isinstance(value, str):
                    if value and value not in found:
                        found.append(value)
                else:
                    note_unreadable(f'{at}.{key}[{position}]', value, 'text')
    return (digests or tags)[:_K8S_IMAGES]


#: Every array that proves a target was actually scanned, for `_is_target_result`.
#: `Packages` is the enumeration a package scan writes; it belongs here.
_TARGET_RESULT_ARRAYS = (
    'Vulnerabilities', 'Packages', 'Licenses', 'Secrets',
    'Misconfigurations', 'MisconfSummary',
)

#: Trivy result array -> the scan class that array's contents belong to, for
#: deciding what a report may close. `Packages` is deliberately ABSENT: it is an
#: enumeration (`--list-all-pkgs`), not evidence the vulnerability scanner ran,
#: and a `--scanners license --list-all-pkgs` report carries it alongside
#: `Licenses`. Counting it here would let exactly the report this scoping exists
#: to contain — a licence-only run — close open vulnerabilities again.
_RESULT_ARRAY_CLASSES = (
    ('Vulnerabilities', CLASS_VULNERABILITY),
    ('Licenses', CLASS_LICENSE),
    ('Secrets', CLASS_SECRET),
    ('Misconfigurations', CLASS_MISCONFIGURATION),
    ('MisconfSummary', CLASS_MISCONFIGURATION),
)


#: What `trivy fs|image|repo` scans when the job passes no `--scanners`.
#: Production's Trivy streams carry both classes (2026-09-27 dump: 64k
#: vulnerability and 105 secret findings), so this is what an undeclared run is.
TRIVY_DEFAULT_SCANNERS = frozenset({CLASS_VULNERABILITY, CLASS_SECRET})

#: `Class` values Trivy writes on licence results: `license` for package
#: licences, `license-file` for `--license-full` file scans (which may carry no
#: `Licenses` array at all when nothing was found).
_LICENSE_RESULT_CLASSES = ('license', 'license-file')


def _scanned_classes(results):
    """The scan classes this report may close findings of (FDI-R6 decision, 2026-09-27).

    A Trivy report cannot say which scanners ran: every finding array is
    `omitempty`, so a clean vulnerability scan, a clean secret scan and a
    licence scan of a lockfile project (Trivy 0.68 writes no `Licenses` for
    lockfile packages) are all "Results with Packages only". Checked against
    real `trivy fs|image --scanners vuln|license|secret` output.

    * **Licence evidence present** (`Licenses`, or `Class: license|license-file`):
      the job asked for licences explicitly, so it is not a default run. Only
      the classes the report itself shows are claimed — a licence-only report
      must never close vulnerabilities.
    * **No licence evidence**: read as Trivy's default run, vulnerability +
      secret, plus whatever else the report shows. A clean default scan closes
      fixed vulnerabilities and secrets again, and licences — which a default
      run never looked at — stay open.

    The residue: an undeclared `--scanners license` (lockfile, nothing found) or
    `--scanners secret` run looks like a default run. Such jobs declare
    `scan_scope`, which always wins over this inference (see
    `scan_scope_from_declaration`).
    """
    classes = set()
    for entry in results or []:
        if not isinstance(entry, dict):
            continue
        for key, scan_class in _RESULT_ARRAY_CLASSES:
            if key in entry:
                classes.add(scan_class)
        if str(entry.get('Class') or '').strip().lower() in _LICENSE_RESULT_CLASSES:
            classes.add(CLASS_LICENSE)
    if CLASS_LICENSE in classes:
        return classes
    return classes | TRIVY_DEFAULT_SCANNERS


#: `Class` of the package results Trivy writes for an image it scanned: the OS packages (`os-pkgs`) and a language's
#: (`lang-pkgs`). A clean image still has one (`--list-all-pkgs`, on by default in `trivy k8s`, lists its packages: the
#: result is {Target, Class, Type} with no `Vulnerabilities`). Nothing else in a cluster report shows that an image was
#: scanned for packages: a config result is a manifest, and a secret result lists no packages.
_IMAGE_RESULT_CLASSES = ('os-pkgs', 'lang-pkgs')

#: The classes a cluster report claims only when it has an image result (PARSE-12 follow-up, open question 2). A run
#: with `--skip-images`, or with scanners that leave the images alone (`--scanners misconfig,rbac`), never looked for
#: vulnerabilities, and read as Trivy's default run it would close every vulnerability it does not list.
K8S_IMAGE_CLASSES = frozenset({CLASS_VULNERABILITY})

#: Resource kinds `trivy k8s` writes for the cluster's own components, not for a workload (real 0.74 output, with or
#: without `--skip-images`): the Kubernetes version (`Cluster`), the control plane's components
#: (`ControlPlaneComponents`) and the node's (`NodeComponents`: kubelet and containerd). Their results are
#: `Class: lang-pkgs` (`Type: kubernetes`, or `gobinary` for the node's containerd), like the language packages of a
#: workload's image, yet no image was scanned for them.
K8S_INFRA_KINDS = frozenset({'Cluster', 'ControlPlaneComponents', 'NodeComponents'})


def _is_image_result(entry):
    """Is `entry` the package result of a scanned image (`_IMAGE_RESULT_CLASSES`)?"""
    return isinstance(entry, dict) and str(entry.get('Class') or '').strip().lower() in _IMAGE_RESULT_CLASSES


def _scanned_classes_kubernetes(results, workload_results=None):
    """`_scanned_classes` for a cluster report (PARSE-12 follow-up): the image report's rule, except that
    `K8S_IMAGE_CLASSES` are claimed only when at least one workload resource has an image result.

    `workload_results` is `results` without those of `K8S_INFRA_KINDS` (a `--skip-images` run still writes those, and
    they must not read as a scanned image); None means every result is a workload's.

    An upload with no `scan_scope` (API v2) is read by this alone. v3 declares the scope, and a declared scope is read
    before this.
    """
    classes = _scanned_classes(results)
    if any(_is_image_result(entry) for entry in (results if workload_results is None else workload_results)):
        return classes
    return classes - K8S_IMAGE_CLASSES


#: The two bare-array forms Trivy wrote before its envelope (SchemaVersion 2):
#: a list of per-target results, or a list of vulnerabilities.
LEGACY_RESULTS = 'results'
LEGACY_VULNERABILITIES = 'vulnerabilities'


def _legacy_array_shape(items):
    """Which legacy Trivy array `items` is, or None when Trivy cannot have written it.

    Every item must be an object of one kind: a result (it names a `Target` or
    carries one of the result arrays) or a vulnerability (`VulnerabilityID`). A
    number, a string, another tool's objects (Gitleaks' `RuleID`) or a mix is
    none of those. `[]` is either and says nothing; it stays accepted.
    """
    if not all(isinstance(item, dict) for item in items):
        return None
    if all('Target' in item or any(key in item for key in _TARGET_RESULT_ARRAYS) for item in items):
        return LEGACY_RESULTS
    if all('VulnerabilityID' in item for item in items):
        return LEGACY_VULNERABILITIES
    return None


#: The `Type` of an OS result is the family of the operating system Trivy found: `os_identity.TRIVY_OS_FAMILIES`
#: (moved there so a stored finding's target can be read against the same list).
_OS_FAMILIES = TRIVY_OS_FAMILIES


def _report_os(data):
    """(family, release) of an image or filesystem report's `Metadata.OS` {Family, Name} (ADV-23), or (None, None).

    Read without notes: Trivy writes `Metadata` on every report, and a value of an unexpected type here only means the
    OS is taken from each result's target instead.
    """
    metadata = data.get('Metadata')
    found = metadata.get('OS') if isinstance(metadata, dict) else None
    if not isinstance(found, dict):
        return None, None
    family = normalize_family(found.get('Family'))
    return (family, normalize_release(found.get('Name'))) if family else (None, None)


def _package_os(report_os, target, purl, result_type):
    """(family, release) of an OS package's system (ADV-23): the report's `Metadata.OS`, else the result's target text
    `image (debian 12.4)` (the only source in a cluster report), else the PURL's `distro=` qualifier, else the result's
    `Type`, which is the family (`_OS_FAMILIES`), with no release."""
    for family, release in (report_os, os_from_target(target), os_from_purl(purl)):
        if family:
            return family, release
    return normalize_family(result_type) if result_type in _OS_FAMILIES else None, None


def _is_os_package_result(result_class: str, result_type: str) -> bool:
    """Does this result list the packages an operating system installed?

    Its `Class` says so (`os-pkgs`). Trivy before 0.20 wrote no `Class`, and then only the `Type` tells an OS result
    from a library's: an OS family (`debian`) against a language (`bundler`). A result with neither says nothing and
    is read as a library, as it always was. `result_class` and `result_type` are lowercased.
    """
    if result_class:
        return result_class == 'os-pkgs'
    return result_type in _OS_FAMILIES


def _trivy_scan_meta(data):
    """RPT-01 part 1: `CreatedAt` (Trivy 0.48+), `SchemaVersion`, the scanned artifact and its OS, when the report
    carries them. Trivy's own version is not in the JSON."""
    metadata = data.get('Metadata') if isinstance(data.get('Metadata'), dict) else {}
    os_info = metadata.get('OS') if isinstance(metadata.get('OS'), dict) else {}
    operating_system = ' '.join(part for part in (scan_meta.text_of(os_info.get('Family'), 50),
                                                  scan_meta.text_of(os_info.get('Name'), 100)) if part)
    return scan_meta.build(
        report_generated_at=scan_meta.iso_utc(data.get('CreatedAt')),
        format_version=scan_meta.text_of(data.get('SchemaVersion'), 20),
        artifact_name=scan_meta.text_of(data.get('ArtifactName')),
        artifact_type=scan_meta.text_of(data.get('ArtifactType'), 50),
        os=operating_system,
    )


class TrivyParser(BaseScanParser):
    def describe_report(self, file_obj, filename: str):
        """A Trivy JSON report is identified by its own top-level shape, not by
        the absence of findings. `{}`, a SARIF document, or a Snyk report all
        parse to zero findings here — without this check, each would look
        exactly like a clean scan and be allowed to close every open finding in
        the stream."""
        data, diagnostics, replaced = load_json_report_counted(file_obj)
        verdict = with_undecodable(self._describe(data, diagnostics), replaced)
        if verdict[0] is not False and isinstance(data, dict):
            # RPT-01 part 1: the run's own record, evidence only. Trivy writes no version of itself into the JSON.
            scan_meta.add_to(verdict[3], scan_meta.safe(_trivy_scan_meta, data))
        return verdict

    def _describe(self, data, diagnostics):
        if data is None:
            return False, None, diagnostics, {}

        # Trivy emits an object with Results (possibly null for a clean scan),
        # or — for the older/array forms this parser already accepts — a bare
        # list of vulnerabilities, or an object carrying Vulnerabilities.
        #
        # Completeness is a SEPARATE question from format, and the only thing
        # that answers it is an explicit `Results` key. Trivy writes one on
        # every real scan, including a clean one ("Results": null). An envelope
        # without it — `{"Metadata": {}}`, a truncated write, a job killed
        # between the header and the findings — is recognisably Trivy-shaped
        # and says nothing whatsoever about what was scanned. Treating the
        # markers alone as proof is what let a metadata-only stub close every
        # open finding in the stream.
        if isinstance(data, list):
            # The legacy bare-array forms carry no envelope and therefore no
            # statement about the run. Parseable, not authoritative. An array
            # Trivy cannot have written is not Trivy's at all (PARSE-01).
            if _legacy_array_shape(data) is None:
                return False, None, [
                    'JSON array whose items are neither Trivy results (Target/Vulnerabilities) '
                    'nor Trivy vulnerabilities (VulnerabilityID)'], {}
            return True, None, ['bare vulnerability array carries no scan envelope'], {'results': 1}
        if not isinstance(data, dict):
            return False, None, ['top level is neither a Trivy report object nor a vulnerability array'], {}
        if _is_kubernetes_report(data):
            return self._describe_kubernetes(data)
        if _is_unnamed_cluster_report(data):
            return False, None, [UNNAMED_CLUSTER_REPORT], {}

        markers = [k for k in ('SchemaVersion', 'ArtifactName', 'ArtifactType', 'Metadata') if k in data]

        if 'Results' in data:
            results = data.get('Results')
            if results is None:
                # Trivy writes "Results": null for a target it scanned and found
                # nothing in only when backed by the scan envelope.
                if not markers:
                    return True, None, ['Results is null with no Trivy envelope'], {'results': 0}
                # "Results": null shows no licence evidence: a clean default
                # run, authoritative about vulnerabilities and secrets only.
                return True, True, ['Results is null (clean scan)'], {
                    'results': 0, COVERAGE_SCANNED_CLASSES: sorted(_scanned_classes([]))}
            if not isinstance(results, list):
                return False, None, ['Results is present but not a list'], {}
            if not results:
                # An empty Results list is Trivy saying "I enumerated targets
                # and there were none to report" only when the envelope backs
                # that up; on its own it is the same unproven claim as a
                # missing key.
                if not markers:
                    return True, None, ['empty Results with no Trivy envelope'], {'results': 0}
                return True, True, [], {'results': 0, COVERAGE_SCANNED_CLASSES: sorted(_scanned_classes([]))}

            # Each entry must actually look like a scanned target. `[{}]` is
            # neither a target nor a result set — it is the previous
            # "marker present, therefore clean scan" hole one level down.
            unusable = [i for i, r in enumerate(results) if not _is_target_result(r)]
            if unusable:
                return True, None, [
                    f'Results entr{"y" if len(unusable) == 1 else "ies"} '
                    f'{unusable} carry no scan target or result set'
                ], {'results': len(results), 'unusable_results': len(unusable)}
            return True, True, [], {
                'results': len(results),
                COVERAGE_SCANNED_CLASSES: sorted(_scanned_classes(results)),
            }

        if 'Vulnerabilities' in data:
            return True, None, ['object carries Vulnerabilities but no Results envelope'], {'results': 1}

        if markers:
            return True, None, [
                f'Trivy envelope ({", ".join(markers)}) with no Results key: '
                f'no evidence any target was scanned'
            ], {'results': 0}

        return False, None, ['no Trivy report markers (SchemaVersion/ArtifactName/Results)'], {}

    @staticmethod
    def _describe_kubernetes(data):
        """Format and completeness of a `trivy k8s` report (PARSE-12, K4 and K5).

        Complete only when it lists at least one resource, every resource is one Trivy writes (a Kind, a Name and
        results that are scanned targets) and none carries `Error`. A summary report is never complete, and neither
        is a report with no resource at all (`{"ClusterName": ...}` alone shows nothing was scanned). The classes a
        complete report may close are the image report's rule, with vulnerabilities only when a resource has an image
        result (`_scanned_classes_kubernetes`).
        """
        present = [key for key in K8S_RESOURCE_LISTS if key in data]
        for key in present:
            if data[key] is not None and not isinstance(data[key], list):
                return False, None, [f'{key} is present but not a list'], {}

        resources, results, workload_results, failed, unusable = 0, [], [], [], []
        for key in present:
            items = data[key]
            if items is None:
                # Every list is omitted when empty; Trivy never writes it as null.
                unusable.append(key)
                continue
            for index, entry in enumerate(items):
                resources += 1
                if not _is_resource(entry):
                    unusable.append(f'{key}[{index}]')
                    continue
                if _resource_failed(entry):
                    failed.append(_named_resource(entry))
                entries = entry['Results'] if 'Results' in entry else []
                if not isinstance(entries, list) or not all(_is_target_result(r) for r in entries):
                    unusable.append(f'{key}[{index}]')
                    continue
                results.extend(entries)
                if entry.get('Kind') not in K8S_INFRA_KINDS:
                    workload_results.extend(entries)

        coverage = {'resources': resources, 'results': len(results)}
        diagnostics = []
        if failed:
            coverage['resources_not_scanned'] = len(failed)
            diagnostics.append(
                f'{len(failed)} resource{"s" if len(failed) != 1 else ""} could not be scanned (Error): '
                f'{_listed(failed)}; findings are imported but nothing is closed')
        if unusable:
            diagnostics.append(
                f'{len(unusable)} resource entr{"y" if len(unusable) == 1 else "ies"} '
                f'({_listed(unusable)}) carry no Kind and Name or no scanned targets')
        if K8S_SUMMARY_LIST in data:
            return True, None, [K8S_SUMMARY_DIAGNOSTIC] + diagnostics, coverage
        if not resources:
            empty = 'trivy k8s report lists no resources: no evidence anything was scanned'
            return True, None, [empty] + diagnostics, coverage
        if failed or unusable:
            return True, None, diagnostics, coverage
        coverage[COVERAGE_SCANNED_CLASSES] = sorted(_scanned_classes_kubernetes(results, workload_results))
        return True, True, diagnostics, coverage

    def parse(self, file_obj, filename: str) -> List[ParsedFinding]:
        data = load_json_lenient(file_obj, filename)

        findings = []
        tally = _SEVERITY.tally()
        # MAL-01: a run with `--list-all-pkgs` lists each language target's packages (`Packages`), vulnerable or not;
        # they are the report's component inventory (`_list_packages`).
        self.start_component_list()
        report_os = (None, None)
        if isinstance(data, list):
            # Legacy bare arrays. `data.get` below used to run on them first
            # and raise AttributeError, so no array ever parsed (PARSE-01).
            shape = _legacy_array_shape(data)
            if shape is None:
                raise ParseError(f'{filename}: JSON array that is not a Trivy report')
            results, where = (data, '') if shape == LEGACY_RESULTS else ([{"Vulnerabilities": data}], None)
        elif isinstance(data, dict):
            if _is_kubernetes_report(data):
                findings = self._parse_kubernetes(data, filename, tally)
                tally.flush(filename)
                return findings
            if _is_unnamed_cluster_report(data):
                raise ParseError(f'{filename}: {UNNAMED_CLUSTER_REPORT}')
            # `Results` is present but null for a clean scan — .get(key, default)
            # returns None there, not the default, which used to make a real Trivy
            # clean report crash the import.
            if data.get("Results") is not None and not isinstance(data.get("Results"), list):
                raise ParseError(f'{filename}: Results is present but not a list')
            results, where = data.get("Results") or [], 'Results'
            if not results and "Vulnerabilities" in data:
                results, where = [data], None
            report_os = _report_os(data)
        else:
            raise ParseError(f'{filename}: top level is neither a Trivy report object nor an array')

        # PARSE-09 part 1: an entry or a value of a type Trivy never writes there is noted and read as absent
        # (base.note_unreadable), which makes the report not complete; it used to raise, a 500 for the import.
        for index, result in objects_in(results, where or ''):
            at = f'{where}[{index}]' if where is not None else ''
            findings.extend(self._result_findings(result, at, tally, report_os=report_os))

        tally.flush(filename)
        return findings

    def _parse_kubernetes(self, data, filename, tally):
        """The findings of a `trivy k8s` report (PARSE-12): each resource's results, read as an image or filesystem
        report's results are, and placed on the resource (`_K8sResource`)."""
        for key in K8S_RESOURCE_LISTS:
            if data.get(key) is not None and not isinstance(data[key], list):
                raise ParseError(f'{filename}: {key} is present but not a list')
        data = without_wrong_types(data, '', text=('ClusterName',))
        cluster = data.get('ClusterName') or ''
        findings = []
        for key in K8S_RESOURCE_LISTS:
            if key not in data:
                continue
            # Omitted when empty, never null: a nulled list is noted, or it would read as a list with nothing in it.
            for index, entry in objects_in(list_value(data[key], key, null_is_empty=False), key):
                at = f'{key}[{index}]'
                entry = without_wrong_types(entry, at, text=('Namespace', 'Kind', 'Name', 'Error'),
                                            arrays=('Metadata', 'Results'))
                resource = _K8sResource(entry.get('Namespace') or '', entry.get('Kind') or '',
                                        entry.get('Name') or '', cluster,
                                        _resource_images(entry.get('Metadata'), f'{at}.Metadata'))
                if 'Results' not in entry:
                    continue    # a resource Trivy scanned and found nothing in (`Results` is omitted when empty)
                where = f'{at}.Results'
                for position, result in objects_in(list_value(entry['Results'], where, null_is_empty=False), where):
                    findings.extend(self._result_findings(result, f'{where}[{position}]', tally, resource))
        return findings

    def _result_findings(self, result, at, tally, resource=None, report_os=(None, None)):
        """The findings of one Trivy result (`at` is where it is in the report, for notes).

        `resource` is the `trivy k8s` resource the result belongs to (PARSE-12), or None for an image, filesystem or
        repository report, whose findings are read exactly as they always were. `report_os` is the report's
        `Metadata.OS` (ADV-23), (None, None) for a cluster report, whose resources may run images of several systems.
        """
        result = without_wrong_types(result, at, text=('Target',))
        # A null Target reads as none (it raised in _dedup_target).
        target = result.get("Target", "") or ""
        result_class = str(result.get('Class') or '').lower()
        result_type = str(result.get('Type') or '').lower()
        # A cluster report's finding arrays are omitted when empty and never null (its results come from Trivy
        # releases that no longer wrote `"Vulnerabilities": null`), so null there is noted.
        null_is_empty = resource is None
        findings = []
        self._list_packages(result, result_class, result_type, target, report_os)
        # Trivy Vulnerabilities (SCA)
        for i, vuln in self._entries(result, 'Vulnerabilities', at, null_is_empty):
            findings.append(self._parse_vulnerability(vuln, target, result_class, result_type, tally=tally,
                                                      where=f'{at}.Vulnerabilities[{i}]'.lstrip('.'),
                                                      resource=resource, report_os=report_os))

        # Trivy Misconfigurations (IaC)
        for i, misconfig in self._entries(result, 'Misconfigurations', at, null_is_empty):
            findings.append(self._parse_misconfig(misconfig, target, tally=tally,
                                                  where=f'{at}.Misconfigurations[{i}]'.lstrip('.'),
                                                  resource=resource, result_type=result_type))

        # Trivy Secrets
        for i, secret in self._entries(result, 'Secrets', at, null_is_empty):
            findings.append(self._parse_secret(secret, target, tally=tally,
                                               where=f'{at}.Secrets[{i}]'.lstrip('.'),
                                               resource=resource, result_type=result_type))

        # Trivy Licenses (`--scanners license`, FDI-08). A licence is not a
        # vulnerability (FDI-00 Decision 7) — no CVE, no EPSS/KEV, no AI
        # review, no SLA — but it is an obligation a reviewer needs to see,
        # so it is reported as its own finding. Tagged `license` so the
        # import's close-scoping and the finding's classification read the
        # same fact.
        licenses = list(self._entries(result, 'Licenses', at, null_is_empty))
        if licenses:
            versions = self._package_versions(result.get("Packages"), f'{at}.Packages'.lstrip('.'))
            for i, license_entry in licenses:
                findings.append(self._parse_license(license_entry, target, versions, tally=tally,
                                                    where=f'{at}.Licenses[{i}]'.lstrip('.'),
                                                    resource=resource, result_type=result_type))
        return findings

    def _list_packages(self, result, result_class, result_type, target='', report_os=(None, None)):
        """MAL-01: a target's `Packages` in the component inventory. Read without `list_value`, so nothing here
        notes a problem: the inventory never changes what the findings or the report's completeness are. A language
        target without its `Packages` list (a run without `--list-all-pkgs`) means the inventory would be partial, so
        the report keeps none. INV-06: an OS package target is listed too (`_list_os_packages`)."""
        if getattr(self, '_listed_components', None) is None or self._listed_overflow:
            return
        try:
            if _is_os_package_result(result_class, result_type):
                self._list_os_packages(result, result_type, target, report_os)
                return
            language = result_class == 'lang-pkgs' or result_type in _TRIVY_TYPE_TO_ECOSYSTEM
            packages = result.get('Packages')
            if not isinstance(packages, list):
                if language:
                    self._listed_overflow = True
                return
            for package in packages:
                if not isinstance(package, dict):
                    continue
                name, version = package.get('Name'), package.get('Version')
                if not isinstance(name, str) or not isinstance(version, str):
                    continue
                identifier = package.get('Identifier')
                purl = identifier.get('PURL') if isinstance(identifier, dict) else None
                parsed = parse_purl(purl.strip()) if isinstance(purl, str) and purl.strip() else None
                if parsed:
                    ecosystem = _PURL_TYPE_TO_ECOSYSTEM.get(parsed['type'], '')
                    self.note_listed_component(ecosystem, parsed['namespace'], parsed['name'] or name,
                                               parsed['version'] or version)
                else:
                    self.note_listed_component(_TRIVY_TYPE_TO_ECOSYSTEM.get(result_type, ''), '', name, version)
        except Exception:
            # Never a parse failure: the report simply keeps no inventory.
            self._listed_overflow = True

    def _list_os_packages(self, result, result_type, target, report_os):
        """INV-06: an OS result's `Packages` (rpm, deb, apk) in the inventory, and the distribution itself once.

        Ecosystem `os_ecosystem(family, release)` (the key ADV-23 gives the finding), name as Trivy writes it, version
        `[epoch:]version[-release]` from `Epoch`, `Version` and `Release`, else from the Package URL: the text of the
        vulnerability's `InstalledVersion`, so a row and an open finding pair up. A result without a `Packages` list
        adds nothing (a run without `--list-all-pkgs`), and neither does the `os` row: a list that held only the
        distribution would claim to be an inventory.
        """
        packages = result.get('Packages')
        if not isinstance(packages, list):
            return
        result_os = _package_os(report_os, target, None, result_type)
        listed = False
        for package in packages:
            if not isinstance(package, dict):
                continue
            name = package.get('Name')
            if not isinstance(name, str):
                continue
            identifier = package.get('Identifier')
            purl = identifier.get('PURL') if isinstance(identifier, dict) else None
            purl = purl.strip() if isinstance(purl, str) else ''
            version = os_package_version(package.get('Epoch'), package.get('Version'), package.get('Release'))
            if not version:
                version = os_package_version_from_purl(purl)
            family, release = result_os if result_os[0] else _package_os(report_os, target, purl, result_type)
            ecosystem = os_ecosystem(family, release)
            if not ecosystem or not version:
                continue
            self.note_listed_component(ecosystem, '', name, version)
            listed = True
        if listed:
            entry = os_entry(*result_os)
            if entry:
                self.note_listed_component(*entry)

    @staticmethod
    def _entries(result, key, at, null_is_empty=True):
        """(index, entry) of one result's finding array. null is Trivy's "none" (it wrote
        `"Vulnerabilities": null` before its arrays were omitempty); another type, and an entry that is not an
        object, are noted and read as absent. `null_is_empty=False` notes null too (a cluster report's results)."""
        where = f'{at}.{key}'.lstrip('.')
        if key not in result:
            return objects_in([], where)
        return objects_in(list_value(result[key], where, null_is_empty), where)

    @staticmethod
    def _package_versions(packages, where='Packages'):
        """{PkgID and PkgName: Version} from a target's package enumeration.

        A Trivy `DetectedLicense` names the package but not its installed
        version, so the version is read from the same target's `Packages` list
        (present when the scan ran with `--list-all-pkgs`). A miss means the
        licence finding simply has no version recorded — not that the package
        has none installed.
        """
        versions = {}
        for index, package in enumerate(list_value(packages, where)):
            if not isinstance(package, dict):
                continue
            package = without_wrong_types(package, f'{where}[{index}]', text=('Version', 'ID', 'Name'))
            version = package.get('Version') or ''
            if not version:
                continue
            package_id = package.get('ID') or ''
            if package_id:
                versions[package_id] = version
            name = package.get('Name') or ''
            if name:
                versions.setdefault(name, version)
        return versions

    def _parse_license(self, license_entry: dict, target: str, package_versions: dict, *, tally,
                       where='', resource=None, result_type='') -> ParsedFinding:
        license_entry = without_wrong_types(license_entry, where,
                                            text=('Name', 'PkgName', 'PkgID', 'Category', 'Link', 'FilePath'))
        name = (license_entry.get('Name') or '').strip() or 'Unknown license'
        package = (license_entry.get('PkgName') or '').strip()
        version = (package_versions.get(license_entry.get('PkgID') or '')
                   or package_versions.get(package, ''))
        category = (license_entry.get('Category') or '').strip().lower() or 'unknown'
        raw_confidence = license_entry.get('Confidence')
        try:
            confidence = float(raw_confidence) if raw_confidence is not None else None
        except (TypeError, ValueError):
            confidence = None

        finding = ParsedFinding(
            title=f"{name} license in {package}" if package else f"{name} license",
            severity=_severity(license_entry, tally),
            description=(
                f"{name} license detected in {package or target}"
                f"{f' {version}' if version else ''}."
            ),
            refs=(license_entry.get('Link') or '').strip(),
            component_name=package,
            component_version=version,
            file_path=license_entry.get('FilePath') or target,
            # The licence NAME is part of the identity on purpose: swapping the
            # licence (MIT -> GPL-3.0) is a new obligation, while bumping the
            # version without touching the licence is the same one. The version
            # is therefore deliberately absent.
            unique_id_from_tool=f"license|{_dedup_target(target)}|{package}|{name}",
            tags=['trivy', 'license'],
            license_category=category,
            license_name=name[:200],
            license_confidence=confidence,
        )
        if resource is not None:
            resource.dress(finding, target, finding.unique_id_from_tool, result_type)
        return finding

    def _parse_vulnerability(self, vuln: dict, target: str, result_class: str = '', result_type: str = '', *,
                            tally, where='', resource=None, report_os=(None, None)) -> ParsedFinding:
        vuln = without_wrong_types(
            vuln, where, text=('VulnerabilityID', 'PkgName', 'InstalledVersion', 'FixedVersion', 'PrimaryURL',
                               'Description', 'Title', 'SeveritySource'),
            objects=('PkgIdentifier', 'CVSS'), arrays=('References', 'CweIDs'))
        title = f"{vuln.get('PkgName', 'Unknown package')} - {vuln.get('VulnerabilityID', 'No CVE')}"
        severity = _severity(vuln, tally)
        
        cve = vuln.get("VulnerabilityID", "") or ""
        if not cve.startswith("CVE-"):
            cve = ""

        is_os_package = _is_os_package_result(result_class, result_type)
        tags = ['trivy', 'os-package'] if is_os_package else ['trivy', 'sca']
        ecosystem = ''
        purl_namespace = ''
        identifier = without_wrong_types(vuln.get('PkgIdentifier') or {}, f'{where}.PkgIdentifier', text=('PURL',))
        purl = (identifier.get('PURL') or '').strip()
        parsed_purl = parse_purl(purl) if purl else None
        if not is_os_package and parsed_purl:
            ecosystem = _PURL_TYPE_TO_ECOSYSTEM.get(parsed_purl['type'], '')
            purl_namespace = parsed_purl['namespace']
        elif not is_os_package:
            ecosystem = _TRIVY_TYPE_TO_ECOSYSTEM.get(result_type, '')
        tags.extend(package_tags(ecosystem, purl_namespace))
        os_family, os_release = (_package_os(report_os, target, purl, result_type) if is_os_package
                                 else (None, None))

        finding = ParsedFinding(
            title=title,
            severity=severity,
            description=vuln.get("Description", "No description provided."),
            mitigation=vuln.get("FixedVersion", ""),
            refs=vuln.get("PrimaryURL", ""),
            component_name=vuln.get("PkgName", ""),
            component_version=vuln.get("InstalledVersion", ""),
            file_path=target,
            cve=cve,
            advisory_id=normalize_ghsa_id(vuln.get("VulnerabilityID")) or "",
            cvssv3_score=self._extract_cvss_score(vuln, where),
            unique_id_from_tool=f"{_dedup_target(target)}|{vuln.get('VulnerabilityID')}|{vuln.get('PkgName')}",
            tags=tags,
            ecosystem=ecosystem,
            purl_namespace=purl_namespace,
            cve_record=self._cve_record(vuln, cve, where),
            os_family=os_family or '',
            os_release=os_release or '',
            # ADV-23: Trivy writes `Status` for every vulnerability it can say something about and leaves it out when
            # it is unknown, so a missing one is stated as '' (a reimport clears an older value). Read without a note:
            # a value of another type is read as absent and makes the report no less complete than before ADV-23.
            vendor_fix_status=normalize_vendor_status(vuln.get('Status')) or '',
        )
        if resource is not None:
            resource.dress(finding, target, finding.unique_id_from_tool, result_type)
        return finding

    def _cve_record(self, vuln: dict, cve: str, where: str = '') -> dict | None:
        """CVP-04: the CVE-level data Trivy reports, for n_cve_source_record.

        Every vendor's CVSS is kept with its vector. The description is not
        labelled NVD: `DataSource` / `SeveritySource` name the advisory the
        package matched, not whose text `Description` is, so it ranks as
        scanner text (CVP-00 decision 6).
        """
        if not cve:
            return None
        from services.parsers.cve_payload import (cvss_entry, cwe_ids, cwe_list_stated, keep_present,
                                                  parse_datetime, reference)
        cvss = []
        for provider, block in sorted((vuln.get('CVSS') or {}).items()):
            if not isinstance(block, dict):
                continue
            block = without_wrong_types(block, f'{where}.CVSS.{provider}', text=('V40Vector', 'V3Vector', 'V2Vector'))
            for version, score_key, vector_key in (('4.0', 'V40Score', 'V40Vector'), ('3.1', 'V3Score', 'V3Vector'),
                                                   ('2.0', 'V2Score', 'V2Vector')):
                entry = cvss_entry(version='', score=block.get(score_key), vector=block.get(vector_key),
                                   provider=provider)
                if entry:
                    entry['version'] = entry['version'] or version
                    cvss.append(entry)
        refs = [r for r in (reference(url) for url in (vuln.get('References') or [])) if r]
        data_source = vuln.get('DataSource') or {}
        extra = {'data_source': data_source.get('ID', '') if isinstance(data_source, dict) else '',
                 'severity_source': vuln.get('SeveritySource') or ''}
        # FREV-01 D2: a field is sent (even empty) only when the report has its key; an absent one keeps the stored value.
        present = {name for name, key, kind in (
            ('title', 'Title', str), ('description', 'Description', str), ('cvss', 'CVSS', dict),
            ('reference_links', 'References', list)) if isinstance(vuln.get(key), kind)}
        # CWE-LIST-STATED-01: a CweIDs list of only unreadable entries says nothing about the CWEs, so it never clears.
        if cwe_list_stated(vuln.get('CweIDs')):
            present.add('cwe_ids')
        if 'DataSource' in vuln or 'SeveritySource' in vuln:
            present.add('extra')
        return keep_present({
            'cve': cve,
            'source': 'trivy',
            'title': (vuln.get('Title') or '').strip(),
            'description': (vuln.get('Description') or '').strip(),
            'published_at': parse_datetime(vuln.get('PublishedDate')),
            'modified_at': parse_datetime(vuln.get('LastModifiedDate')),
            'cvss': cvss,
            'cwe_ids': cwe_ids(vuln.get('CweIDs')),
            'reference_links': refs,
            'extra': {k: v for k, v in extra.items() if v},
        }, present)

    def _parse_misconfig(self, misconfig: dict, target: str, *, tally, where='', resource=None,
                         result_type='') -> ParsedFinding:
        misconfig = without_wrong_types(misconfig, where,
                                        text=('ID', 'Title', 'Description', 'Resolution', 'PrimaryURL'))
        title = f"{misconfig.get('ID', 'Misconfig')}: {misconfig.get('Title', 'No title')}"
        severity = _severity(misconfig, tally)
        
        finding = ParsedFinding(
            title=title,
            severity=severity,
            description=misconfig.get("Description", "No description"),
            mitigation=misconfig.get("Resolution", ""),
            refs=misconfig.get("PrimaryURL", ""),
            file_path=target,
            unique_id_from_tool=f"{_dedup_target(target)}|{misconfig.get('ID')}",
            tags=["trivy", "misconfig"]
        )
        if resource is not None:
            # A cluster report names a config result after the resource (`Kind/Name`), which the identity already
            # holds: there the check id alone identifies the finding (PARSE-12). Any other target stays in it.
            check = f"{misconfig.get('ID')}" if resource.is_own_manifest(target) else finding.unique_id_from_tool
            resource.dress(finding, target, check, result_type)
        return finding

    def _parse_secret(self, secret: dict, target: str, *, tally, where='', resource=None,
                      result_type='') -> ParsedFinding:
        secret = without_wrong_types(secret, where, text=('Title', 'RuleID'), integers=('StartLine',))
        title = f"Secret detected: {secret.get('Title', 'Unknown Secret')}"
        severity = _severity(secret, tally, default='High')
        line = secret.get("StartLine")

        finding = ParsedFinding(
            title=title,
            severity=severity,
            description=f"Secret rule matched: {secret.get('RuleID', '')}",
            file_path=target,
            line=line,
            unique_id_from_tool=f"{_dedup_target(target)}|{secret.get('RuleID')}|{line}",
            tags=["trivy", "secret"]
        )
        if resource is not None:
            # A secret in the resource's own manifest (a ConfigMap's data, a container's env value) is found in a
            # temporary file whose name changes every run: the rule and the line identify it (PARSE-12-F1).
            found = (f"{secret.get('RuleID')}|{line}" if resource.is_own_manifest(target)
                     else finding.unique_id_from_tool)
            resource.dress(finding, target, found, result_type)
        return finding

    def _extract_cvss_score(self, vuln: dict, where: str = '') -> float | None:
        # null reads as none; a CVSS that is not an object was taken out by _parse_vulnerability.
        cvss = vuln.get("CVSS") or {}
        # Check nvd or redhat
        for source in ["nvd", "redhat", "ghsa"]:
            if source in cvss:
                block = object_value(cvss[source], f'{where}.CVSS.{source}')
                score = block.get("V3Score")
                if score is not None:
                    value = cvss_score_value(score, f'{where}.CVSS.{source}.V3Score')
                    if value is not None:
                        return value
        return None
