"""CI recipes: how each catalog scanner is run and what it uploads (CIGEN-01).

One `Recipe` per built-in scanner, keyed by its `DEFAULT_SCANNERS` name. The catalog stays the product's source of
truth (parser, aliases, what closes); a recipe only adds what a pipeline needs to know: the image, the command, the
report it writes and which exit codes mean "found something" rather than "failed". A coverage test ties the two
lists together, so a scanner cannot gain a parser without a recipe, or a recipe without a catalog row.

Closing semantics are not repeated here: `closes(recipe)` asks `scanner_catalog_service.closing_capability`.

Images are pinned by tag and digest. Air-gapped installations mirror them: the `CI_RECIPE_IMAGE_OVERRIDES` setting
(services/setting_registry.py) maps a recipe name to the mirrored reference. Every command below was checked against
its pinned image's own `--help` (plan: internal plan CIGEN-01).
"""
from __future__ import annotations

import json
import logging
import posixpath
import re
from dataclasses import dataclass
from types import SimpleNamespace

from flask_babel import force_locale, gettext

from services import scanner_catalog_service as catalog

logger = logging.getLogger(__name__)

UPLOAD, FULL = 'upload', 'full'

#: The setting that replaces recipe images (SET-02 registry, type `image_map`).
IMAGE_OVERRIDES_KEY = 'CI_RECIPE_IMAGE_OVERRIDES'

#: `scan_type=SARIF`: the scanner is read from the file's driver name.
GENERIC_SARIF = 'SARIF'


@dataclass(frozen=True)
class Param:
    """A value the command needs. `default` None means the caller must give one."""
    name: str                   # placeholder in `command`, e.g. 'target' for {target}
    variable: str               # the script variable holding it, e.g. 'SCAN_TARGET'
    label: str
    default: str | None = None
    kind: str = 'path'          # 'path' (never starts with '-'), 'url' (http/https), 'scope' (Trivy scanners)


@dataclass(frozen=True)
class Recipe:
    scanner: str                # the catalog name, sent as scan_type
    report_file: str            # what the scanner writes, relative to the working directory
    report_format: str          # one line, for the page and the script's comment
    image: str = ''             # tag@digest; empty for upload-only recipes
    command: str = ''           # placeholders: {report}, {report_name} and each Param's {name}
    findings_exit_codes: tuple = ()     # non-zero codes that mean "ran, and found something"
    params: tuple = ()
    install: str = ''           # a package step for images that do not ship the tool
    source: str = ''            # upload-only: where the report comes from
    report_path: str = ''       # where the report lands when not report_file (ZAP writes under /zap/wrk)
    may_write_nothing: bool = False     # a clean run can leave no file (Nuclei -o)
    writes_absolute_paths: bool = False  # the report carries the build machine's checkout path
    notes: tuple = ()
    # CIGEN-02: running inside the image. `binary` when the scanner is not on the image's PATH; `ci_image` when the
    # image has no shell a CI job can run in (Grype: the -debug tag has /busybox/sh). Measured with Docker,
    # internal review evidence CIGEN-02.
    binary: str = ''
    ci_image: str = ''
    # `docker run` targets (GitHub, Azure, Jenkins; services/ci_docker.py). The container runs as the runner's user,
    # with a writable home and temp directory in a cache mount outside the checkout. `docker_workdir`: where the
    # checkout is mounted, when the scanner writes elsewhere than /src; `docker_args`: added to the scanner's
    # arguments, to move a directory it writes to into the cache (the plan's writable_dirs); `docker_root`: the image
    # installs the scanner first (pip), so the container runs as root.
    docker_workdir: str = ''
    docker_args: tuple = ()
    docker_root: bool = False
    # Shell lines run before the scanner, after the script's variables are set (ZAP creates its report directory).
    setup: tuple = ()
    # DAST-03: the URLs the scan visited, the evidence that lets a routed Project close only what was visited. The
    # file sits next to the report (`visits_path` where the scanner writes it, like `report_path`); it is uploaded as
    # `visited_urls` only when it is there, so a scan that wrote none uploads exactly as before.
    visits_file: str = ''
    visits_path: str = ''
    # ADV-15 step (d): a software-composition scanner whose report names packages the content check can compare. When
    # the generator is given the scan-runner image, an upload from a build job can carry the file lists of those
    # packages (`content_index`, services/ci_content_index.py). A scanner without it never gets the step.
    content_index: bool = False
    # ONB-01 part 4: a scanner that reads the history. A shallow clone shows it part of the history, and with
    # close_old_findings a secret in an older commit would count as gone: the generated job fetches everything.
    full_history: bool = False
    # ONB-01 part 5: the CI/CD variables (names only, never values) the scanner reads when the pipeline runs it, so the
    # wizard can say so before the first run instead of only in the generated file's comments.
    secrets: tuple = ()

    def version_from_image(self, image=None):
        """The scanner's own version when the pinned image's tag is one (`aquasec/trivy:0.74.0@sha256:...` gives
        `0.74.0`, `zricethezav/gitleaks:v8.30.1` gives `8.30.1`), else None. A recipe that installs the tool into a
        general image (Bandit, pip-audit) or runs it in a language image (npm audit) has a tag that names that image's
        version, not the scanner's, so it gives none; neither does a tag such as `node-22` or `latest`."""
        if self.install or self.docker_root or not self.command:
            return None
        reference = (image or self.image or '').split('@', 1)[0]
        _name, separator, tag = reference.rpartition(':')
        if not separator or '/' in tag:
            return None
        match = _IMAGE_VERSION.fullmatch(tag)
        return match.group(1) if match else None

    @property
    def modes(self) -> tuple:
        return (UPLOAD, FULL) if self.command else (UPLOAD,)

    @property
    def report(self) -> str:
        return self.report_path or self.report_file

    def visits_for(self, report) -> str | None:
        """Where the visited-URL list is, for a report at `report`: beside it. None when the recipe writes none."""
        if not self.visits_file:
            return None
        if self.report_path and report == self.report_path:
            return self.visits_path
        directory = posixpath.dirname(report)
        return posixpath.join(directory, self.visits_file) if directory else self.visits_file


#: A tag that is a bare release number, with or without a leading `v`: `0.74.0`, `v8.30.1`, `3.11.1`.
_IMAGE_VERSION = re.compile(r'v?(\d+(?:\.\d+){1,3})')

TARGET = Param('target', 'SCAN_TARGET', 'Directory to scan', '.')

_TRIVY_SCOPE = Param('scope', 'SCAN_SCOPE', 'Trivy scanners (--scanners)', 'vuln,secret', kind='scope')
_SEMGREP_RULES = Param('rules', 'SEMGREP_RULES', 'Semgrep rules (--config)', 'p/default')
_TARGET_URL = Param('url', 'SCAN_URL', 'Target URL', None, kind='url')
#: CISCAN-01: OSS Index matches Java libraries by package, so a CVE NVD has no CPE for yet is still found. It needs an
#: account; without credentials Dependency-Check switches that analyzer off on its own. Option names: the
#: Dependency-Check CLI arguments page (--ossIndexUsername, --ossIndexPassword, --ossIndexRemoteErrorWarnOnly).
_DC_NOTES = (
    'Dependency-Check needs an NVD API key for a timely database update: pass --nvdApiKey "$NVD_API_KEY".',
    'For Java libraries, Dependency-Check also matches by package through Sonatype OSS Index, which needs an account: '
    'keep its credentials in masked CI variables (OSS_INDEX_USERNAME, OSS_INDEX_TOKEN) and pass --ossIndexUsername '
    '"$OSS_INDEX_USERNAME" --ossIndexPassword "$OSS_INDEX_TOKEN" --ossIndexRemoteErrorWarnOnly true; without them that '
    'analyzer stays off.',
)

#: The ZAP image has no /zap/wrk, and zap-baseline.py exits 3 on a report option without it (measured 2026-09-30;
#: `report_dir` in tests/fixtures/cigen/image-probe.json). Under `docker run` it is the mounted checkout: a no-op.
_ZAP_WORKDIR = ('mkdir -p "$(dirname "$REPORT")"',)

#: DAST-03: ZAP's baseline scan cannot run an Automation Framework `export` job, so a scan hook asks the running ZAP
#: for the URLs it accessed (`core.urls`, what `export` writes with `type: url, source: history`) before it shuts down.
#: A hook that fails prints why and leaves no list (it asks ZAP first and opens the file only then, so a failed call
#: cannot leave an empty list, which would read as "nothing visited"); the upload then goes without evidence.
_ZAP_VISITS_HOOK = (
    '# Visit evidence: a scan hook lists the URLs this ZAP visited, so a routed Project closes only what was visited.',
    'rm -f "$VISITS"',
    "printf '%s\\n' \\",
    '  "def zap_pre_shutdown(zap):" \\',
    '  "    try:" \\',
    '  "        text = \'\'.join(url + chr(10) for url in zap.core.urls())" \\',
    '  "        with open(\'/zap/wrk/zap-urls.txt\', \'w\') as handle:" \\',
    '  "            handle.write(text)" \\',
    '  "    except Exception as exc:" \\',
    '  "        print(\'The visited-URL list was not written: %s\' % exc)" \\',
    '  > "$(dirname "$VISITS")/secops-zap-hook.py"',
)

_GITLAB_SOURCE = ('The GitLab analyzer artifact ({file}). Upload it after the analyzer job, '
                  'or read it from the pipeline\'s job artifacts.')

RECIPES = {r.scanner: r for r in (
    Recipe('Trivy Scan', 'trivy.json', 'JSON (trivy --format json)',
           content_index=True,
           image='aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969',
           # MAL-01-F2: `--list-all-pkgs` makes the report list every package it examined, the component inventory's source.
           command='trivy fs --scanners {scope} --list-all-pkgs --format json --output {report} {target}',
           params=(_TRIVY_SCOPE, TARGET),
           notes=('scan_scope is the --scanners list of this run; only those classes are closed.',
                  'For a container image, run trivy image with the same options instead of trivy fs.')),
    Recipe('Dependency Check Scan', 'dependency-check-report.json', 'JSON (dependency-check --format JSON)',
           content_index=True,
           image='owasp/dependency-check:12.2.2@sha256:ad169904106250816059f113d374d63a49a7cb0fd2c5e476d05c4fb814cc77b9',
           command='dependency-check.sh --scan {target} --format JSON --out {report}',
           binary='/usr/share/dependency-check/bin/dependency-check.sh',
           # Its data directory is not writable as the runner's user (probe, 2026-09-30).
           docker_args=('--data', '/secops-cache/dependency-check'),
           params=(TARGET,), notes=_DC_NOTES, secrets=('NVD_API_KEY', 'OSS_INDEX_USERNAME', 'OSS_INDEX_TOKEN')),
    Recipe('Fortify Scan', 'scan.fpr', 'FPR (or its audit.fvdl)',
           source='The FPR that sourceanalyzer or ScanCentral SAST writes (licensed; not run by this recipe).'),
    Recipe('Semgrep', 'semgrep.sarif', 'SARIF (semgrep --sarif)',
           image='semgrep/semgrep:1.178.0@sha256:32e459968daabe7ab86968184a29109b9564aa00392401156f9788452b42786b',
           command='semgrep scan --config {rules} --sarif --output {report} {target}',
           params=(_SEMGREP_RULES, TARGET),
           notes=('Air-gapped: point SEMGREP_RULES at a local rules directory instead of the registry.',)),
    Recipe('Snyk Scan', 'snyk.json', 'JSON (snyk test --json-file-output)',
           image='snyk/snyk:node-22@sha256:a8e351a7961446afe0547f434905efe375baee3a00e56b16b6108591e4785a1b',
           command='snyk test --json-file-output={report} {target}',
           findings_exit_codes=(1,), params=(TARGET,), secrets=('SNYK_TOKEN',),
           notes=('Needs SNYK_TOKEN in the environment; the image is linux/amd64 only. Exit 2 and 3 are failures. '
                  'Snyk Code is its own scanner: use the Snyk Code Scan recipe.',)),
    Recipe('ZAP Scan', 'zap.xml', 'XML (zap-baseline.py -x)',
           image='ghcr.io/zaproxy/zaproxy:2.16.1@sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab',
           command='zap-baseline.py -t {url} -x {report_name} --hook=/zap/wrk/secops-zap-hook.py',
           report_path='/zap/wrk/zap.xml', docker_workdir='/zap/wrk', findings_exit_codes=(1, 2), params=(_TARGET_URL,),
           visits_file='zap-urls.txt', visits_path='/zap/wrk/zap-urls.txt', setup=_ZAP_WORKDIR + _ZAP_VISITS_HOOK,
           notes=('zap-baseline.py writes its report under /zap/wrk; exit 1 and 2 mean alerts, 3 a failure.',
                  'A scan hook writes the URLs ZAP visited to zap-urls.txt beside the report; it is uploaded as '
                  'visited_urls when present, so a routed Project closes only what was visited.')),
    Recipe('CycloneDX SBOM', 'bom.json', 'CycloneDX JSON or XML (1.4 or later) with a vulnerabilities section',
           content_index=True,
           source='A CycloneDX BOM, JSON or XML (1.4 or later), that lists vulnerabilities (for example a Dependency-Track '
                  'export). A BOM without vulnerabilities imports nothing.'),
    Recipe('OSV Scan', 'osv.json', 'JSON (osv-scanner --format json)',
           content_index=True,
           image='ghcr.io/google/osv-scanner:v2.6.0@sha256:afd838850ac1a0fcc15ff4a041dc9ba11123c3f0d2666217a5f0fcf9222b55fa',
           command='osv-scanner scan source --recursive --format json --output-file {report} {target}',
           binary='/osv-scanner',
           findings_exit_codes=(1,), params=(TARGET,),
           notes=('Exit 128 (no packages found) is treated as a failure: nothing was scanned.',)),
    Recipe('Gitleaks Scan', 'gitleaks.json', 'JSON (gitleaks --report-format json)',
           image='zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f',
           command='gitleaks git --no-banner --redact --report-format json --report-path {report} {target}',
           findings_exit_codes=(1,), params=(TARGET,), full_history=True,
           notes=('Scans the history of the checkout, so it needs a full clone: a shallow clone would scan only part '
                  'of it, and closing old findings would then close secrets in older commits. The generated job '
                  'asks for the full clone where the CI allows it.',
                  'Secret values are redacted (--redact): neither the report file nor the upload carries them.')),
    Recipe('Trufflehog Scan', 'trufflehog.json', 'JSON Lines (trufflehog --json)',
           image='trufflesecurity/trufflehog:3.97.9@sha256:52e67fef4d054ecff5c2ce4b4ae376626d1ef54aa0898b53cac19c25e92e14db',
           command='trufflehog filesystem --json --no-update {target} > {report}',
           params=(TARGET,), full_history=True),
    Recipe('Semgrep JSON Report', 'semgrep.json', 'JSON (semgrep --json)',
           image='semgrep/semgrep:1.178.0@sha256:32e459968daabe7ab86968184a29109b9564aa00392401156f9788452b42786b',
           command='semgrep scan --config {rules} --json --output {report} {target}',
           params=(_SEMGREP_RULES, TARGET)),
    Recipe('Bandit Scan', 'bandit.json', 'JSON (bandit -f json)',
           image='python:3.13-slim@sha256:7c61056e61ac89e852de05f3dc6fa51a6dd2181797bceed46aa725dd7cb2cd3b',
           install='pip install bandit==1.9.4', docker_root=True,
           command='bandit -r {target} -f json -o {report}',
           findings_exit_codes=(1,), params=(TARGET,)),
    Recipe('Gosec Scanner', 'gosec.json', 'JSON (gosec -fmt=json)',
           image='securego/gosec:2.24.6@sha256:2cf71ea78210c496c65e3a987576a9c8317b68e20f2960520b3f6f8f9f539be5',
           command='gosec -track-suppressions -fmt=json -out={report} -no-fail {target}',
           params=(Param('target', 'SCAN_TARGET', 'Go packages', './...'),),
           writes_absolute_paths=True,
           notes=('gosec writes absolute paths; the upload sends source_root (SECOPS_SOURCE_ROOT, default: the working '
                  'directory) and the dashboard strips it, so a finding keeps its identity across build directories.',)),
    Recipe('SonarQube Scan', 'sonar-report.json', 'JSON (Web API export or sonar-report)',
           source='A saved /api/issues/search and/or /api/hotspots/search response, or the sonar-report '
                  '--save-report-json export.'),
    Recipe('Anchore Grype', 'grype.json', 'JSON (grype -o json)',
           content_index=True,
           image='anchore/grype:v0.119.0@sha256:8c2c9234a345577a6d321a4753aa3ee1276d8975c8452d2344a56b57733ecad3',
           command='grype dir:{target} --output json --file {report}',
           binary='/grype',
           ci_image='anchore/grype:v0.119.0-debug@sha256:166001ed93ae8463acad508c746586ced665abe9d817ae452ed9b781ddb6cebb',
           params=(TARGET,),
           notes=('The grype image has no shell; a CI job runs its -debug tag (/busybox/sh). A mirror of Anchore '
                  'Grype in CI_RECIPE_IMAGE_OVERRIDES must be that tag.',)),
    Recipe('NPM Audit v7+ Scan', 'npm-audit.json', 'JSON (npm audit --json)',
           content_index=True,
           image='node:22-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402',
           command='npm audit --json > {report}',
           findings_exit_codes=(1,),
           notes=('Run in the package directory, after a lockfile exists. npm also exits 1 on its own errors; '
                  'such a report is refused at upload (422), nothing is closed.',)),
    Recipe('pip-audit Scan', 'pip-audit.json', 'JSON (pip-audit -f json)',
           content_index=True,
           image='python:3.13-slim@sha256:7c61056e61ac89e852de05f3dc6fa51a6dd2181797bceed46aa725dd7cb2cd3b',
           install='pip install pip-audit==2.10.1', docker_root=True,
           command='pip-audit --requirement {requirements} --format json --output {report}',
           findings_exit_codes=(1,),
           params=(Param('requirements', 'REQUIREMENTS_FILE', 'Requirements file', 'requirements.txt'),)),
    Recipe('GitLab SAST Report', 'gl-sast-report.json', 'GitLab SAST report JSON',
           source=_GITLAB_SOURCE.format(file='gl-sast-report.json')),
    Recipe('GitLab Dependency Scanning Report', 'gl-dependency-scanning-report.json',
           'GitLab Dependency Scanning report JSON', content_index=True,
           source=_GITLAB_SOURCE.format(file='gl-dependency-scanning-report.json')),
    Recipe('GitLab Container Scan', 'gl-container-scanning-report.json', 'GitLab Container Scanning report JSON',
           source=_GITLAB_SOURCE.format(file='gl-container-scanning-report.json')),
    Recipe('GitLab Secret Detection Report', 'gl-secret-detection-report.json',
           'GitLab Secret Detection report JSON',
           source=_GITLAB_SOURCE.format(file='gl-secret-detection-report.json')),
    Recipe('GitLab DAST Report', 'gl-dast-report.json', 'GitLab DAST report JSON',
           source=_GITLAB_SOURCE.format(file='gl-dast-report.json')),
    Recipe('Checkov Scan', 'checkov.json', 'JSON (checkov -o json)',
           image='bridgecrew/checkov:3.3.20@sha256:6d20ebbcde58b2dce6e3151a6771fefa4d468281fe442475455623f5799b9f53',
           command='checkov --directory {target} --output json --soft-fail > {report}',
           params=(TARGET,)),
    Recipe('KICS Scan', 'kics.json', 'JSON (kics --report-formats json)',
           image='checkmarx/kics:v2.1.20@sha256:3e5a268eb8adda2e5a483c9359ddfc4cd520ab856a7076dc0b1d8784a37e2602',
           command='kics scan --path {target} --output-path . --output-name kics --report-formats json '
                   '--ignore-on-exit results',
           params=(TARGET,)),
    Recipe('Nuclei Scan', 'nuclei.jsonl', 'JSON Lines (nuclei -jsonl)',
           image='projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb',
           command='nuclei -target {url} -jsonl -output {report}',
           may_write_nothing=True, params=(_TARGET_URL,)),
    Recipe('Burp Scan', 'burp.xml', 'XML ("Report selected issues" export)',
           source='Burp Suite\'s "Report selected issues" XML export (not run by this recipe).'),
    Recipe('Tenable Scan', 'scan.nessus', '.nessus XML export',
           source='The .nessus export of a Tenable/Nessus scan (the CSV export is not read).'),
    Recipe('OpenVAS Parser', 'openvas.xml', 'Greenbone XML report',
           source='The Greenbone/OpenVAS report downloaded as XML.'),
    # PARSE-13. The image of the Snyk Scan recipe: one CLI. `--sarif-file-output` and the exit codes are from this
    # image's `snyk code test --help` (CLI 1.1307.4, 2026-09-30).
    Recipe('Snyk Code Scan', 'snyk-code.sarif', 'SARIF (snyk code test --sarif-file-output)',
           image='snyk/snyk:node-22@sha256:a8e351a7961446afe0547f434905efe375baee3a00e56b16b6108591e4785a1b',
           command='snyk code test --sarif-file-output={report} {target}',
           findings_exit_codes=(1,), params=(TARGET,), secrets=('SNYK_TOKEN',),
           notes=('Needs SNYK_TOKEN in the environment and Snyk Code enabled for the organisation; the image is '
                  'linux/amd64 only. Exit 2 and 3 are failures (3: no supported source files).',
                  "The CLI writes the SARIF file for a clean run too. An issue ignored in Snyk imports as a false "
                  "positive when the report carries its suppression (Snyk's documentation names --include-ignores; "
                  "this image's --help does not list it, so the recipe does not add it); one missing from a complete "
                  "report closes like a fixed one.")),
)}

#: The generic SARIF upload: the scanner is taken from the file (every run's driver must be registered).
SARIF_RECIPE = Recipe(GENERIC_SARIF, 'results.sarif', 'SARIF 2.1.0',
                      source='Any SARIF file whose tool.driver.name is registered in the scanner catalog.',
                      notes=('scan_type=SARIF cannot be preflighted (the scanner is in the file); to keep the '
                             'new-stream check, send the registered scanner name as scan_type instead.',))


@dataclass(frozen=True)
class RoutingRecipe:
    """DAST-04 part 5 (S3): not a scanner. It reads a cluster's routing objects and sends them to a Product's DAST
    routing suggestions (`POST /api/v3/dast-route-sources/`), so it has no catalog row, no import identity and no
    closing semantics, and it stays out of `RECIPES`. The generator writes it with `ci_generator.generate_routing`."""
    name: str
    image: str                  # tag@digest of an image with a shell and kubectl (the GitLab read job runs in it)
    command: str                # what the read runs, as the page and the document say it
    resources: str              # `kubectl get <resources>`
    fallback_resources: str     # a cluster without the Gateway API has no HTTPRoute: kubectl then refuses the pair
    report_file: str            # the file sent; its name is the source's name on the page
    kind: str                   # the `kind` sent: `k8s` keeps one source whether or not the list holds HTTPRoutes
    notes: tuple = ()

    @property
    def modes(self) -> tuple:
        return (UPLOAD, FULL)


#: The read job's image: a shell, kubectl 1.34.1 and curl (`alpine/k8s`; the official registry.k8s.io/kubectl image
#: has no shell for a CI job to start, measured 2026-10-05 with Docker). Mirror it with CI_RECIPE_IMAGE_OVERRIDES.
ROUTING_RECIPE = RoutingRecipe(
    name='Kubernetes routing manifests',
    image='alpine/k8s:1.34.1@sha256:ec714df3813b5405292860f8a1c55c5727bf8c33c88992f1e981efad8065547f',
    command='kubectl get ingress,httproute -A -o json',
    resources='ingress,httproute',
    fallback_resources='ingress',
    report_file='k8s-routes.json',
    kind='k8s',
    notes=('Reads Ingress and HTTPRoute objects only (names, hosts, paths, backends); no Secret is asked for.',
           '-A needs the right to list them in every namespace; SECOPS_K8S_NAMESPACE reads one namespace instead.',
           "The file name is the source's name: a later file of the same name replaces it; one name per cluster."))


def custom_recipe(scanner_name) -> Recipe:
    """An admin-defined scanner (Settings › Parsers): upload only, the report is the admin's format."""
    return Recipe(scanner_name, 'report.json', 'The format of this scanner\'s custom parser',
                  source='The report your scanner writes; edit REPORT if it is not report.json.')


def recipe_for(scanner_name) -> Recipe | None:
    """The built-in recipe for a catalog name (case and separators do not matter), or the SARIF recipe."""
    if catalog.is_generic_sarif(scanner_name):
        return SARIF_RECIPE
    key = catalog.normalize_scanner_name(scanner_name)
    for recipe in RECIPES.values():
        if catalog.normalize_scanner_name(recipe.scanner) == key:
            return recipe
    return None


def recipe_names() -> tuple:
    """Every name `CI_RECIPE_IMAGE_OVERRIDES` may key: the recipes that run an image, and the CI upload image."""
    return (tuple(name for name, recipe in RECIPES.items() if recipe.image) + (UPLOAD_IMAGE_KEY,)
            + (ROUTING_RECIPE.name,))


def closes(recipe) -> str:
    """The catalog's closing capability for a built-in recipe; a custom or SARIF upload is judged by the server."""
    if recipe.scanner not in RECIPES:
        return catalog.CLOSES if recipe is SARIF_RECIPE else catalog.NEVER_CLOSES
    tool = SimpleNamespace(parser_definition_id=None, parser_key=_parser_key(recipe.scanner))
    return catalog.closing_capability(tool)


def _parser_key(name):
    return next(parser_key for (scanner, parser_key, *_rest) in catalog.DEFAULT_SCANNERS if scanner == name)


def image_overrides() -> dict:
    """The `CI_RECIPE_IMAGE_OVERRIDES` setting as a dict; an unreadable stored value is ignored and logged."""
    from services import setting_registry as registry
    spec = registry.spec_for(IMAGE_OVERRIDES_KEY)
    text, source = registry.current(spec)
    try:
        # The message only reaches the log, which stays English whatever the request's language.
        with force_locale('en'):
            return registry.parse(spec, text)
    except registry.SettingValueError as exc:
        logger.warning('[CI_RECIPES] %s from %s is not used: %s', IMAGE_OVERRIDES_KEY, source, exc)
        return {}


def image_for(recipe, overrides=None) -> str:
    if overrides is None:
        overrides = image_overrides()
    return overrides.get(recipe.scanner) or recipe.image


def ci_image_for(recipe, overrides=None) -> str:
    """The image a CI job runs the scanner in: the override, else the recipe's CI image, else its image."""
    if overrides is None:
        overrides = image_overrides()
    return overrides.get(recipe.scanner) or recipe.ci_image or recipe.image


#: The CI upload job's image: curl, sed and tr under a POSIX sh (busybox). No bash, no jq; the upload core needs none.
UPLOAD_IMAGE = 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
#: Its key in CI_RECIPE_IMAGE_OVERRIDES, next to the recipe names.
UPLOAD_IMAGE_KEY = 'Upload (curl)'


def upload_image(overrides=None) -> str:
    if overrides is None:
        overrides = image_overrides()
    return overrides.get(UPLOAD_IMAGE_KEY) or UPLOAD_IMAGE


def routing_image(overrides=None) -> str:
    """The routing recipe's read image: its CI_RECIPE_IMAGE_OVERRIDES entry, else `ROUTING_RECIPE.image`."""
    if overrides is None:
        overrides = image_overrides()
    return overrides.get(ROUTING_RECIPE.name) or ROUTING_RECIPE.image


def parse_overrides(text) -> dict:
    """Validate the setting's JSON: an object from recipe name to image reference. Raises ValueError."""
    text = (text or '').strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        raise ValueError(gettext('Enter a JSON object, e.g. {"Trivy Scan": "registry.example/trivy:0.74.0"}.')) from None
    if not isinstance(data, dict):
        raise ValueError(gettext('Enter a JSON object from recipe name to image.'))
    names = recipe_names()
    unknown = sorted(k for k in data if k not in names)
    if unknown:
        raise ValueError(gettext('Not a recipe with an image: %(unknown)s. Names: %(names)s.',
                                 unknown=', '.join(unknown), names=', '.join(names)))
    return data
