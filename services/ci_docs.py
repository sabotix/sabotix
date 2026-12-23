"""Data for the scanner and CI documentation pages (CIGEN-03, part 1).

A page is the recipe (`ci_recipes`), the CI target record (`ci_targets`) and code the generator writes now. The only
text written for people is `SUMMARIES` (one paragraph per scanner) and `ci_targets.CiTarget.notes`; everything else a
page says is read from the recipe (image, command, parameters, report, exit codes, notes), so documentation and the
generated code cannot drift apart.

* The examples are `ci_generator.generate()` output for a neutral identity (K12) and sample parameter values, made on
  every request (K5) and never cached: they carry the installation's own dashboard address, site name and mirrored
  images. The installation's facts are read once per page (`installation()`), not once per example; the generator would
  read the image setting from the database on every call.
* An example is exactly the generator's text. `tests/test_cigen_03_docs.py` compares each with a direct call, and
  checks that every recipe, SARIF, an admin-added scanner and every CI target has a page.
* A dashboard address the generator would refuse (not a plain http(s) address) cannot be written into an example:
  the examples then carry a placeholder and `Installation.dashboard_usable` says so, so the page can warn instead of
  failing.

Nothing here writes to the database; `scanners()` writes the built-in defaults on the first call of an installation
(`catalog.importable`), so the caller commits, like the parsers page.
"""
from __future__ import annotations

from dataclasses import dataclass

from flask_babel import lazy_gettext

from services import ci_generator as gen
from services import ci_recipes, ci_targets, integration_service

#: Neutral names for the documentation examples (K12): nothing of the installation's own data reaches a page that
#: every signed-in user may read.
EXAMPLE_PRODUCT, EXAMPLE_PROJECT, EXAMPLE_ENVIRONMENT, EXAMPLE_SERVICE = 'my-product', 'my-product-api', 'main', 'api'
#: The address examples carry when the installation's own cannot be written into a script.
PLACEHOLDER_URL = 'https://secops.example.com'
#: The value of a required URL parameter (ZAP, Nuclei) in an example.
EXAMPLE_TARGET_URL = 'https://app.example.com'

#: One paragraph per scanner: what it does and what the pipeline does with it. The key set is `ci_recipes.RECIPES` plus
#: SARIF (a test keeps them equal); an admin-added scanner gets `CUSTOM_SUMMARY`.
SUMMARIES = {
    'Trivy Scan': lazy_gettext(
        'Scans a checkout for known vulnerabilities in operating-system packages and language dependencies and, when '
        'asked, for secrets, licenses and misconfigurations. The pipeline runs it in its pinned image and uploads the '
        'JSON report.'),
    'Dependency Check Scan': lazy_gettext(
        'OWASP Dependency-Check identifies the libraries of a project and matches them against the National '
        'Vulnerability Database. The pipeline runs it in its pinned image and uploads the JSON report; without an NVD '
        'API key the first run takes a while to download the vulnerability data. For Java libraries it can also match '
        'by package through Sonatype OSS Index, which needs an account: keep the credentials in masked CI variables.'),
    'Fortify Scan': lazy_gettext(
        'Fortify finds security weaknesses in source code by static analysis. It is licensed software, so the '
        'pipeline does not run it: it uploads the FPR file your own Fortify run writes.'),
    'Semgrep': lazy_gettext(
        'Semgrep is a static analysis tool that finds insecure code patterns with rules you choose. The pipeline runs '
        'it in its pinned image and uploads the SARIF report.'),
    'Snyk Scan': lazy_gettext(
        "Snyk checks a project's dependencies for known vulnerabilities. The pipeline runs it in its pinned image and "
        'uploads the JSON report; it needs a Snyk token in the SNYK_TOKEN variable.'),
    'Snyk Code Scan': lazy_gettext(
        "Snyk Code checks a project's own source code for security flaws. The pipeline runs it in its pinned image "
        'and uploads the SARIF report; it needs a Snyk token in the SNYK_TOKEN variable and Snyk Code enabled for '
        'the organisation.'),
    'ZAP Scan': lazy_gettext(
        'The OWASP ZAP baseline scan spiders a running web application and reports what its passive rules find; it '
        'does not attack the application. The pipeline runs it in its pinned image against the address you give and '
        'uploads the XML report.'),
    'CycloneDX SBOM': lazy_gettext(
        'A CycloneDX bill of materials that also lists vulnerabilities, for example an export from Dependency-Track. '
        'The pipeline cannot produce it, so this recipe only uploads; a bill of materials without a vulnerabilities '
        'section imports nothing.'),
    'OSV Scan': lazy_gettext(
        "OSV-Scanner matches a project's dependencies against the OSV vulnerability database. The pipeline runs it in "
        'its pinned image and uploads the JSON report.'),
    'Gitleaks Scan': lazy_gettext(
        "Gitleaks looks for hard-coded secrets such as keys, tokens and passwords in a repository's git history. The "
        'pipeline runs it in its pinned image and uploads the JSON report.'),
    'Trufflehog Scan': lazy_gettext(
        'TruffleHog searches files for leaked credentials. The pipeline runs it in its pinned image and uploads its '
        'JSON Lines report.'),
    'Semgrep JSON Report': lazy_gettext(
        "Semgrep static analysis written as Semgrep's own JSON report instead of SARIF. The pipeline runs it in its "
        'pinned image and uploads that file.'),
    'Bandit Scan': lazy_gettext(
        'Bandit finds common security problems in Python code. The pipeline installs a pinned version of it into a '
        'Python image when the job runs, and uploads the JSON report.'),
    'Gosec Scanner': lazy_gettext(
        'Gosec inspects Go source code for security problems. The pipeline runs it in its pinned image and uploads '
        'the JSON report, with the checkout directory removed from the file paths.'),
    'SonarQube Scan': lazy_gettext(
        'Imports the vulnerabilities and security hotspots SonarQube has found, from a saved Web API response or a '
        'sonar-report export. The pipeline does not run SonarQube, so this recipe only uploads.'),
    'Anchore Grype': lazy_gettext(
        'Grype scans a directory or an image for known vulnerabilities in operating-system packages and language '
        'dependencies. The pipeline runs it in its pinned image and uploads the JSON report.'),
    'NPM Audit v7+ Scan': lazy_gettext(
        "npm audit checks the dependency tree of a Node.js project against npm's advisories. The pipeline runs it in "
        'a Node image, so a lockfile must exist, and uploads the JSON report.'),
    'pip-audit Scan': lazy_gettext(
        'pip-audit checks the packages of a Python requirements file for known vulnerabilities. The pipeline installs '
        'a pinned version of it into a Python image when the job runs, and uploads the JSON report.'),
    'GitLab SAST Report': lazy_gettext(
        "The report GitLab's SAST analyzers write. The pipeline does not run the analyzer: run its job first and "
        'upload the report it keeps as an artifact.'),
    'GitLab Dependency Scanning Report': lazy_gettext(
        "The report GitLab's Dependency Scanning analyzers write. The pipeline does not run the analyzer: run its job "
        'first and upload the report it keeps as an artifact.'),
    'GitLab Container Scan': lazy_gettext(
        "The report GitLab's Container Scanning analyzers write. The pipeline does not run the analyzer: run its job "
        'first and upload the report it keeps as an artifact.'),
    'GitLab Secret Detection Report': lazy_gettext(
        "The report GitLab's Secret Detection analyzers write. The pipeline does not run the analyzer: run its job "
        'first and upload the report it keeps as an artifact.'),
    'GitLab DAST Report': lazy_gettext(
        "The report GitLab's DAST analyzers write. The pipeline does not run the analyzer: run its job first and "
        'upload the report it keeps as an artifact.'),
    'Checkov Scan': lazy_gettext(
        'Checkov checks infrastructure-as-code files, such as Terraform, CloudFormation, Kubernetes manifests and '
        'Dockerfiles, for misconfigurations. The pipeline runs it in its pinned image and uploads the JSON report.'),
    'KICS Scan': lazy_gettext(
        'KICS finds misconfigurations in infrastructure-as-code files. The pipeline runs it in its pinned image and '
        'uploads the JSON report.'),
    'Nuclei Scan': lazy_gettext(
        'Nuclei sends template-based checks to a running target and reports what matches. The pipeline runs it in its '
        'pinned image against the address you give and uploads the JSON Lines report; a clean run writes no file, so '
        'an empty one is uploaded.'),
    'Burp Scan': lazy_gettext(
        'The XML export of the issues you selected in Burp Suite (Report selected issues). The pipeline does not run '
        'Burp, so this recipe only uploads.'),
    'Tenable Scan': lazy_gettext(
        'The .nessus export of a Tenable or Nessus scan. The pipeline does not run the scan, so this recipe only '
        'uploads; the CSV export is not read.'),
    'OpenVAS Parser': lazy_gettext(
        'A Greenbone (OpenVAS) report downloaded as XML. The pipeline does not run the scan, so this recipe only '
        'uploads.'),
    'SARIF': lazy_gettext(
        "Results from any tool that writes SARIF 2.1.0. The tool's name in the file picks the scanner, so that tool "
        'has to be registered in the scanner catalog first (Settings › Parsers). This recipe only '
        'uploads.'),
}

#: What a scanner an administrator added under Configuration › Universal parsers gets instead.
CUSTOM_SUMMARY = lazy_gettext(
    'A scanner an administrator registered under Settings › Parsers. Its report is in the format of '
    'its custom parser, so this recipe only uploads; the code assumes report.json, and you can change the path.')


def summary_for(scanner) -> object:
    """The paragraph for a `ScannerChoice`: its own, or the generic one for a scanner an admin added."""
    return SUMMARIES.get(scanner.name) if scanner.builtin and scanner.name in SUMMARIES else CUSTOM_SUMMARY


#: "What it closes": one text per closing capability and one extra for a recipe with a scope parameter (Trivy). Whole
#: sentences without values, so each is one msgid (no parameters in a lazy string).
_CLOSES_TEXT = lazy_gettext(
    'An upload of this scanner with close_old_findings=true closes the findings of its scan stream that the report no '
    'longer contains. A clean run is a valid report and closes everything in scope.')
_CLOSES_IF_FINDINGS_TEXT = lazy_gettext(
    'An upload of this scanner with close_old_findings=true closes the findings of its scan stream that the report no '
    'longer contains, but only when the report holds at least one finding: a clean run writes an empty list, which '
    'cannot be told from a run that failed, so an empty report closes nothing.')
_NEVER_CLOSES_TEXT = lazy_gettext(
    'An upload of this scanner never closes findings, whatever close_old_findings says: it adds and updates findings '
    'only, because its report cannot prove that the run finished. Findings are closed by fixing them or by a person.')
_SCOPE_TEXT = lazy_gettext(
    'The report does not say which classes were scanned, so the upload names them in scan_scope, and only the '
    'classes named there are closed. An upload that closes without scan_scope is refused.')
_PREFLIGHT_TEXT = lazy_gettext(
    'Before the first upload of a stream, the generated shell, GitLab, GitHub, Azure, Jenkins and Bitbucket code runs the '
    'preflight and stops if the stream would be new, so a typo in the title or the service cannot start a second '
    'stream. The curl command cannot do this.')
_SARIF_TEXT = lazy_gettext(
    'scan_type=SARIF cannot be preflighted, because the scanner is only known from the file. To keep the new-stream '
    'check, upload with the registered scanner name as scan_type.')


def closing_text(scanner) -> tuple:
    """The paragraphs of a scanner page's "What it closes" card, from facts the code holds: the catalog's closing
    capability, whether the recipe has a scope parameter and whether the generated code can preflight."""
    capability = scanner.closing
    first = {'closes': _CLOSES_TEXT, 'closes_unless_empty': _CLOSES_IF_FINDINGS_TEXT}.get(capability,
                                                                                            _NEVER_CLOSES_TEXT)
    paragraphs = [first]
    if capability == 'never':
        return tuple(paragraphs)
    if any(p.kind == 'scope' for p in scanner.recipe.params):
        paragraphs.append(_SCOPE_TEXT)
    if scanner.recipe is ci_recipes.SARIF_RECIPE:
        paragraphs.append(_SARIF_TEXT)
    else:
        paragraphs.append(_PREFLIGHT_TEXT)
    return tuple(paragraphs)


# ----------------------------------------------------------------------------------------------------------------
# What a page reads once

@dataclass(frozen=True)
class Installation:
    """This installation's facts every example of a page uses."""
    dashboard_url: str          # what the examples carry (the placeholder when the setting cannot be written)
    dashboard_configured: bool  # the setting has a value (False: the code would carry the localhost fallback)
    dashboard_usable: bool      # the setting is a plain http(s) address
    site_name: str
    overrides: dict             # CI_RECIPE_IMAGE_OVERRIDES: recipe name -> mirrored image

    @property
    def upload_image(self) -> str:
        return ci_recipes.upload_image(self.overrides)


def installation() -> Installation:
    """Read the dashboard address, the site name and the image mirror setting, once."""
    from services.branding_service import BrandingService
    status = integration_service.dashboard_status()
    return Installation(
        dashboard_url=status.url if status.usable else PLACEHOLDER_URL,
        dashboard_configured=status.configured,
        dashboard_usable=status.usable,
        site_name=BrandingService.get_branding_context()['site_name'],
        overrides=ci_recipes.image_overrides())


def example_identity(scanner_name) -> gen.Identity:
    """The neutral names of every example (K12); the test title is the scanner's own name."""
    return gen.Identity(product_name=EXAMPLE_PRODUCT, project_name=EXAMPLE_PROJECT, environment=EXAMPLE_ENVIRONMENT,
                        test_title=scanner_name, service=EXAMPLE_SERVICE)


def sample_params(recipe) -> dict:
    """Values for the parameters a recipe cannot default: a URL for ZAP and Nuclei. The rest use their defaults."""
    return {p.name: EXAMPLE_TARGET_URL for p in recipe.params if p.default is None}


@dataclass(frozen=True)
class Example:
    target: ci_targets.CiTarget
    mode: str
    text: str
    filename: str
    lines: int
    warnings: tuple         # the generator's own notes (English; they are comments of the code)


def example_modes(recipe, target) -> tuple:
    """The modes an example is made in for this recipe and target: running first, then upload-only."""
    return tuple(m for m in (ci_recipes.FULL, ci_recipes.UPLOAD) if m in recipe.modes and m in target.modes)


def make_example(recipe, target, mode, facts) -> Example:
    """`ci_generator.generate()` for the example identity; `facts` is the page's `Installation`."""
    out = gen.generate(recipe, identity=example_identity(recipe.scanner), target=target.key, mode=mode,
                       params=sample_params(recipe), dashboard_url=facts.dashboard_url, site_name=facts.site_name,
                       overrides=facts.overrides)
    return Example(target, mode, out.text, out.filename, out.text.count('\n'), tuple(out.warnings))


def examples_for(recipe, facts) -> list:
    """Every (target x mode) example of a recipe, in the registry's order."""
    return [make_example(recipe, target, mode, facts)
            for target in ci_targets.REGISTRY for mode in example_modes(recipe, target)]


# ----------------------------------------------------------------------------------------------------------------
# The pages

@dataclass
class ScannerPage:
    scanner: integration_service.ScannerChoice
    enabled: bool                   # the installation accepts uploads for it (an admin may have disabled a built-in)
    summary: object
    image: str                      # the image the pipeline runs (the mirror when set); '' for an upload-only recipe
    ci_image: str                   # the image a GitLab job runs it in
    image_overridden: bool
    examples: list
    facts: Installation
    groups: list                    # every scanner, for the links
    targets: tuple                  # every CI tool, for the links


@dataclass
class CiPage:
    target: ci_targets.CiTarget
    example: Example                # Trivy Scan, running it where the target can, else uploading
    groups: list                    # every scanner, for the links
    others: tuple                   # the other CI tools
    facts: Installation


def scanner_page(name, session):
    """The documentation page data for the scanner `name` (its name, an alias or its slug), or None when no built-in
    recipe, SARIF or registered scanner has it. A built-in an admin disabled still has its page, with
    `enabled=False`."""
    groups = integration_service.scanners(session)
    scanner = integration_service.find_scanner(session, name, groups=groups)
    enabled = scanner is not None
    if scanner is None:
        scanner = integration_service.builtin_choice(name)
    if scanner is None:
        return None
    recipe = scanner.recipe
    facts = installation()
    return ScannerPage(
        scanner=scanner, enabled=enabled, summary=summary_for(scanner),
        image=ci_recipes.image_for(recipe, facts.overrides) if recipe.image else '',
        ci_image=ci_recipes.ci_image_for(recipe, facts.overrides) if recipe.image else '',
        image_overridden=bool(recipe.image and facts.overrides.get(recipe.scanner)),
        examples=examples_for(recipe, facts), facts=facts, groups=groups, targets=ci_targets.REGISTRY)


def ci_page(target, session):
    """The documentation page data for a CI tool (a `CiTarget` or its key), or None for an unknown one."""
    target = target if isinstance(target, ci_targets.CiTarget) else ci_targets.get(target)
    if target is None:
        return None
    facts = installation()
    trivy = ci_recipes.RECIPES[integration_service.DEFAULT_SCANNER]
    mode = example_modes(trivy, target)[0]
    return CiPage(target=target, example=make_example(trivy, target, mode, facts),
                  groups=integration_service.scanners(session),
                  others=tuple(t for t in ci_targets.REGISTRY if t.key != target.key), facts=facts)
