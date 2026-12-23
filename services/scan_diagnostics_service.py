"""Why a scan Job failed, in words.

A failed runner reached the scan page as the Kubernetes Job condition alone: "Job has reached the specified backoff
limit". Which container failed, and with what exit code, sat in the pod's status, which nothing read; and the
scanner's own exit code never arrived through the callback, because the failing init container ended the pod before
the uploader ran. Production job 15 (2026-09-30): Semgrep exited 7, its rules could not be loaded, because the runner
image did not carry the bundled open rules the scan had selected, and the page said "backoff limit".

Two readers share the tables here:

* the reconcile sweep, when a Job fails, reads the pod's container statuses (`diagnose_failed_job`);
* the callback, when a runner delivers an exit code and no report (`scanner_failure_errors`).

Every sentence is an `N_` msgid with its values (I18N-09): the scan page shows it in the viewer's language, the API
and the log keep the English. The sentences are whole: a translated reason is never spliced into another sentence.
"""
import logging
import re
from urllib.parse import urlsplit, urlunsplit

from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from utils.errors import LocalizedError, N_

logger = logging.getLogger(__name__)

#: The release whose runner image first carries the bundled open Semgrep rules (AIR-08, `COPY rules/bundled/` in
#: scan-runner/Dockerfile). An image built from an older checkout has no `/opt/scan-runner/rules/bundled`, and a scan
#: that selects the bundled rules fails with Semgrep's MISSING_CONFIG (exit code 7).
BUNDLED_RULES_MIN_RELEASE = '0.8.0'

#: What the runner delivers of a failed scanner's stderr (`scanner_error`), after the runner's own redaction; the
#: callback redacts it again and keeps this many characters. A constant: the runner's contract, not a knob.
SCANNER_OUTPUT_CHARS = 300

#: Semgrep's documented exit codes (docs.semgrep.dev/cli-reference, "Exit codes"; semgrep/error.py). 1 is findings
#: with --error and is in SCANNER_FINDINGS_EXIT_CODES; 7 has its own sentences below, by the rule source it names.
SEMGREP_EXIT_CODES = {
    2: N_('Semgrep failed (exit code 2): a fatal error before or during the scan; the runner log has its message.'),
    3: N_('Semgrep could not parse a file in the scanned language (exit code 3).'),
    4: N_('Semgrep found an invalid pattern in a rule (exit code 4); check the rules configured for this scan.'),
    5: N_('A Semgrep rules file is not valid YAML (exit code 5); check the rules configured for this scan.'),
    8: N_('Semgrep does not support a language named in the rules (exit code 8).'),
    13: N_('Semgrep refused the API key it was given (exit code 13); this scan uses no Semgrep account, so a '
           'SEMGREP_APP_TOKEN in the runner environment is the likely cause.'),
    14: N_('Semgrep reported a failed scan (exit code 14); the runner log has its message.'),
}
#: Trivy runs without --exit-code (its default is 0 whatever it finds), so a non-zero code is an error: Trivy exits 1
#: when it cannot finish (trivy.dev, "Exit code"; cmd/trivy/main.go).
TRIVY_EXIT_CODES = {
    1: N_('Trivy failed (exit code 1): it did not finish the scan, most often because its vulnerability database '
          'could not be downloaded or read; the runner log has its message.'),
    # MS-07N: the runner's own code (07N-3, `BUILD_UNRESOLVED`): the scope has no manifest Trivy reads directly, and the
    # build sandbox restored no .NET project, so a scan would have read as clean.
    79: N_('Trivy was not started (exit code 79): the build sandbox restored no .NET project and the scope has no '
           'lock file Trivy reads directly, so a scan would have read as clean. The build resolution on this page says '
           'why.'),
    # MS-TRIVY-01: the runner's own code (`TRIVY_TARGETS_FAILED`): the scope has several paths, Trivy scanned each one in
    # its own pass (`trivy fs` takes one target), and the reports could not be merged into one. A failed pass is
    # Trivy's own exit code, not this one.
    77: N_('Trivy scanned the scope paths one by one (exit code 77), but the reports could not be merged into one, '
           'so no result was kept. Run the scan again; the runner log has the reason.'),
    # MS-07N: the runner's own code (`TRIVY_BUILD_DEPS_FAILED`): the second Trivy pass over the restored lock files failed
    # or its result could not be merged into the first.
    78: N_('Trivy could not scan the restored .NET lock files (exit code 78), so the results for the .NET dependencies '
           'are incomplete. The findings listed are real; the build resolution on this page says what was restored.'),
}
#: INT-08 part 4: what Trivy prints when the registry it pulls its database from refuses it (go-containerregistry's
#: transport errors: `unexpected status code 402 Payment Required`, `UNAUTHORIZED`, a token request's `401`). Read in
#: the scanner's last output the runner delivers; each class is one fixed sentence, never the output itself.
TRIVY_REGISTRY_REFUSALS = (
    (re.compile(r'status code 402|402 Payment Required|\bDENIED\b'),
     N_('Trivy could not download its vulnerability database: the registry refused it with HTTP 402. When the '
        'database comes from the intel feed\'s registry, the feed licence is not active; images already on the '
        'nodes and an offline volume keep working.')),
    (re.compile(r'status code 401|401 Unauthorized|\bUNAUTHORIZED\b'),
     N_('Trivy could not download its vulnerability database: the registry did not accept its login (HTTP 401). '
        'Check the Secret named in MANUAL_SCAN_FEED_CREDENTIAL_SECRET holds the feed licence key for that '
        'registry.')),
)
#: MS-07C (K4 a): what a failed Trivy Image run prints when the registry the IMAGE comes from did not serve it:
#: go-containerregistry's transport errors (`GET https://<host>/v2/<name>/manifests/<digest>: UNAUTHORIZED`, `DENIED`,
#: a bare `401`). Trivy fetches its database first, so output that names the database says the failure was there and
#: keeps its own sentence.
_IMAGE_PULL_REFUSAL = re.compile(r'(?i:unauthorized|authentication required|status code 40[13]|40[13] forbidden)'
                                 r'|\bDENIED\b|requested access to the resource is denied')
#: MS-IMAGE-NOT-FOUND: what the registry says when it has no such image: the distribution spec's error codes
#: `MANIFEST_UNKNOWN` (the tag or digest is not in a repository the registry knows) and `NAME_UNKNOWN` (the repository
#: is not), as go-containerregistry prints them (`GET https://<host>/v2/<name>/manifests/<ref>: MANIFEST_UNKNOWN:
#: manifest unknown`), and the human text some registries print instead (`name unknown: The repository with name ...`,
#: `repository name not known to registry`). A credential refusal in the same output wins (`image_not_found` checks it).
_IMAGE_NOT_FOUND = re.compile(r'\b(?:MANIFEST_UNKNOWN|NAME_UNKNOWN)\b'
                              r'|(?i:\bmanifest unknown\b|\bname unknown\b|repository name not known to registry)')
_TRIVY_DB_FAILURE = re.compile(r'(?i)vulnerability db|\bdb error|java db|trivy-db|trivy-java-db|db\.repository')
IMAGE_REGISTRY_REFUSAL = N_('The registry did not serve the image: it needs a credential this installation does not '
                            'have for %(host)s, or refused the one it has. Add or check the registry under Package '
                            'Registries.')
IMAGE_NOT_FOUND = N_('The image or its tag was not found in the registry %(host)s, or the registry login in use '
                     'cannot see it. Check the image address in the scan definition.')
IMAGE_NOT_FOUND_NO_RETRY = N_('This scan was not retried: the same image would be missing again. Correct the image '
                              'address or the registry login, then run the scan again.')
#: OSV-Scanner 2.6.0, cmd/osv-scanner/internal/cmd/run.go: 1 is findings (SCANNER_FINDINGS_EXIT_CODES), 127 any
#: logged error, 128 ErrNoPackagesFound, 129 ErrAPIFailed, 130 an invalid osv-scanner.toml.
OSV_SCANNER_EXIT_CODES = {
    # The runner's own code (`OSV_NOT_STARTED`, scan-runner/runner.py): an offline scan whose local database holds no
    # ecosystem dump is not started, so it cannot read as a scan with no findings.
    78: N_('OSV-Scanner was not started (exit code 78): the scanner database volume holds no OSV database '
           '(osv/osv-scalibr/*/all.zip), so a scan would have read as clean. Fill the volume from the '
           'intel feed export or run the scanner data updater.'),
    127: N_('OSV-Scanner failed (exit code 127): a general error, such as an unreadable lockfile or an invalid '
            'argument; the runner log has its message.'),
    128: N_('OSV-Scanner found no packages to scan (exit code 128): the scope holds no lockfile or manifest it '
            'recognises.'),
    129: N_('OSV-Scanner could not query the vulnerability data (exit code 129): osv.dev was unreachable, or the '
            'offline database is missing.'),
    130: N_('OSV-Scanner refused its configuration (exit code 130); check the osv-scanner.toml in the repository.'),
}
#: Manual scan 07-2: the runner does not start Dependency-Check when the build sandbox resolved no module (part 07-3,
#: `BUILD_UNRESOLVED`): the build-resolved part of the scan would be empty and read as clean.
DEPCHECK_BUILD_UNRESOLVED = 79
DEPCHECK_EXIT_CODES = {
    DEPCHECK_BUILD_UNRESOLVED: N_('Dependency-Check was not started (exit code 79): the build sandbox resolved the '
                                  'dependencies of no module, so a scan would have read as clean. The build '
                                  'resolution on this page says why.'),
}
#: SCANCFG-01 phase 3. Gitleaks runs with `--exit-code 0`, so a finding is exit 0 (no entry in
#: SCANNER_FINDINGS_EXIT_CODES) and every other code is a scan that did not finish: 1 is Gitleaks' own error (cobra's
#: fatal exit: an invalid configuration, an unreadable tree or report path). 78 is the runner's own code
#: (`GITLEAKS_NOT_STARTED`, scan-runner/runner.py): the generated configuration could not be written, so Gitleaks was
#: not started and a scan with no configuration cannot read as clean.
GITLEAKS_EXIT_CODES = {
    1: N_('Gitleaks failed (exit code 1): it did not finish the scan, most often because the .gitleaks.toml in the '
          'repository is not valid; the runner log has its message.'),
    78: N_('Gitleaks was not started (exit code 78): the runner could not write the configuration it generates for '
           'this scan (the exclusions and the repository\'s own .gitleaks.toml), so a scan would not have been the '
           'one that was asked for. Run the scan again; the runner log has the reason.'),
}
#: DAST-20-B: zap-baseline.py / zap-full-scan.py (1 FAIL and 2 WARN are findings, `SCANNER_FINDINGS_EXIT_CODES`) and the
#: runner's own 78 (scan-runner/runner.py `ZAP_NOT_STARTED`: the reachability check before ZAP starts).
ZAP_EXIT_CODES = {
    3: N_('ZAP failed (exit code 3): the scan did not finish or wrote no report, so nothing was imported. The runner '
          'log has ZAP\'s message; a target that answered slowly or a scan that hit its time limit are the usual '
          'causes.'),
    78: N_('ZAP was not started (exit code 78): the target did not answer from the scan runner within two minutes, so '
           'nothing was scanned. A target on a private address needs an egress overlay in the runner namespace; check '
           'that the address answers and run the scan again.'),
    # DAST-20-E: run-scanner refused the OpenAPI document of an API scan before ZAP started; its sentence follows.
    79: N_('ZAP was not started (exit code 79): the API document could not be used, so nothing was scanned. The runner\'s '
           'last output says why: an address off the target, a document that is too large or not OpenAPI, servers '
           'that are not the target, or a document whose operations all change data when the definition does not '
           'allow that.'),
}
#: MS-GRYPE-01. Grype is run without `--fail-on`, so a finding is exit 0 (no entry in SCANNER_FINDINGS_EXIT_CODES) and
#: every other code is a scan that did not finish. Exit 1 is Grype's own error; the three causes measured on v0.122.1
#: (`internal review evidence MS-GRYPE-01`) have a sentence of their own below.
GRYPE_EXIT_CODES = {
    1: N_('Grype failed (exit code 1): it did not finish the scan, most often because its vulnerability database could '
          'not be downloaded, did not fit the disk it is unpacked to, or is too old; the runner log has its message.'),
}
#: What a failed Grype run prints for each of those causes, read in the scanner's last output the runner delivers: no
#: space left while the database was unpacked (the more specific cause, so it is checked first), a database older than
#: the age Grype allows (`the vulnerability database was built 2 hours ago (max allowed age is 1 hour)`), and a database
#: that could not be fetched or loaded (`failed to load vulnerability db: database does not exist`, or a failed download
#: from grype.anchore.io). Each class is one fixed sentence, never the output itself.
GRYPE_DB_FAILURES = (
    (re.compile(r'no space left on device'),
     N_('Grype could not unpack its vulnerability database: there was no space left in the database directory. The '
        'database needs about 4 GiB; check the Grype storage limit under Settings, Runner and the free storage of the '
        'node.')),
    (re.compile(r'vulnerability database was built .{1,60} ago|max allowed age'),
     N_('Grype did not scan: its vulnerability database is older than the age Grype allows (120 hours by default). Run '
        'the scan again; if it keeps happening, the database published at grype.anchore.io is not being refreshed.')),
    (re.compile(r'database does not exist|failed to load vulnerability db|grype\.anchore\.io'),
     N_('Grype could not download its vulnerability database from grype.anchore.io: the address is not reachable from '
        'the runner or the download did not finish. Allow the runner to reach grype.anchore.io on port 443, or '
        'deselect Grype.')),
)
SCANNER_EXIT_CODES = {
    'Grype': GRYPE_EXIT_CODES,
    'ZAP': ZAP_EXIT_CODES,
    'Gitleaks': GITLEAKS_EXIT_CODES,
    'Dependency-Check': DEPCHECK_EXIT_CODES,
    'Semgrep': SEMGREP_EXIT_CODES,
    'Trivy': TRIVY_EXIT_CODES,
    'Trivy Image': TRIVY_EXIT_CODES,
    'OSV-Scanner': OSV_SCANNER_EXIT_CODES,
}
#: The runner's other containers, by name (k8s_scan_job_service.checkout_container / uploader_container).
CONTAINER_EXIT_CODES = {
    'checkout': {
        128: N_('git could not clone the repository (exit code 128): the clone credential, the ref or the route to '
                'the SCM host is wrong; the checkout log has git\'s message.'),
    },
    'uploader': {
        1: N_('The uploader could not deliver the reports to the callback address after its retries; check '
              'MANUAL_SCAN_CALLBACK_BASE_URL and the runner namespace\'s route to it.'),
    },
}
#: A container image that cannot start (a `waiting` reason, never an exit code).
IMAGE_PULL_REASONS = ('ImagePullBackOff', 'ErrImagePull', 'InvalidImageName', 'ImageInspectError')

_SEMGREP_MISSING_CONFIG = 7
_SIGKILL_CODES = (137, -9)
_SIGTERM_CODES = (143, -15)
_SCANNER_BY_CONTAINER = {name: scanner for scanner, name in k8s.SCANNER_CONTAINER_NAMES.items()}


# ---------------------------------------------------------------------------
# One exit code, one sentence
# ---------------------------------------------------------------------------
def semgrep_configs_of(job):
    """The Semgrep rule sources the job was frozen with, as `k8s_scan_job_service._semgrep_argv` reads them."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    value = snapshot.get('semgrep_ruleset') or ''
    configs = [part.strip() for part in re.split(r'[,\n]+', str(value)) if part.strip()]
    if snapshot.get('semgrep_rules_volume') and not snapshot.get('semgrep_ruleset'):
        configs = [ms.SEMGREP_LOCAL_RULES_PATH]
    return list(dict.fromkeys(configs)) or [ms.SEMGREP_BUNDLED_RULES_PATH]


def _shown_config(config):
    """A Semgrep config as a page or a stored error may show it: a URL login (`user:pw@`, a token as the user) is
    dropped, and the rest masked like the scanner output (`scan_log_service.redact_log`), as ingest masks the runner's
    `ruleset_version` (`manual_scan_callback_service._stored_ruleset_version`)."""
    from services.scan_log_service import redact_log
    text = str(config)
    try:
        parts = urlsplit(text)
        if '@' in parts.netloc:
            text = urlunsplit(parts._replace(netloc=parts.netloc.rpartition('@')[2]))
    except ValueError:
        pass
    return redact_log(text)


def semgrep_rule_source(configs, volume=None):
    """PROD-02-F2-4: which rules a Semgrep run used, as one sentence (`LocalizedError`, so the page translates it):
    the bundled open rules, a Registry pack list, a mounted volume, or a mix. Read from the job's frozen configs, not
    from the runner's report (an older image says nothing). Only Semgrep-hosted configs are Registry rules: a URL to
    the organisation's own rules host gets the plain sentence (`ms.is_semgrep_hosted_config`). Each config is shown
    masked (`_shown_config`): the job page and a failed task's stored error print it."""
    configs = list(configs or ())
    packs = [config for config in configs if ms.is_semgrep_hosted_config(config)]
    others = [config for config in configs if config not in packs]
    if packs:
        return LocalizedError(
            N_('Rule source: Semgrep Registry rules (%(packs)s), under the Semgrep Rules License v1.0.'),
            packs=', '.join(_shown_config(config) for config in packs))
    if ms.SEMGREP_LOCAL_RULES_PATH in others:
        return LocalizedError(
            N_('Rule source: rules mounted from %(volume)s, with the bundled open rules.'),
            volume=volume or 'MANUAL_SCAN_SEMGREP_RULES_VOLUME')
    if ms.semgrep_bundled_only(others):
        return LocalizedError(N_('Rule source: the bundled open rules (MIT) carried by the runner image.'))
    return LocalizedError(N_('Rule source: %(configs)s.'),
                          configs=', '.join(_shown_config(config) for config in others) or ms.SEMGREP_BUNDLED_RULES_PATH)


def short_image(image, digest=None):
    """`repository@sha256:<12 hex>` for a message: enough to tell two images apart, short enough to read."""
    image = str(image or '')
    if '@' in image and not digest:
        image, digest = image.rsplit('@', 1)
    digest = str(digest or '')
    if not digest:
        return image
    prefix, _, hexdigest = digest.partition(':')
    return f'{image}@{prefix}:{hexdigest[:12]}' if hexdigest else f'{image}@{digest}'


def explain_exit_code(scanner, exit_code, *, configs=(), image=None, volume=None, container=None):
    """One sentence for a known exit code of `scanner` (or of the runner container `container`), else None.

    Semgrep's 7 (MISSING_CONFIG) is read with the rule sources the scan used: with the bundled open rules among them
    the image is what is missing, with a mounted volume the mount is. A signal (137/-9, 143/-15) reads the same for
    every scanner.
    """
    try:
        code = int(exit_code)
    except (TypeError, ValueError):
        return None
    name = scanner or container or 'scanner'
    if code in _SIGKILL_CODES:
        return LocalizedError(
            N_('%(name)s was killed (SIGKILL, exit code %(exit_code)s): most often the container ran out of memory '
               '(OOMKilled), or the pod was stopped at its deadline; raise its memory limit in Settings if the scan '
               'is large.'), name=name, exit_code=code)
    if code in _SIGTERM_CODES:
        return LocalizedError(
            N_('%(name)s was stopped (SIGTERM, exit code %(exit_code)s): the pod was deleted or reached its '
               'deadline.'), name=name, exit_code=code)
    if scanner == 'Semgrep' and code == _SEMGREP_MISSING_CONFIG:
        configs = list(configs or ())
        if ms.SEMGREP_BUNDLED_RULES_PATH in configs:
            return LocalizedError(
                N_('Semgrep could not load its rules (exit code 7): the bundled open rules at %(path)s are not in '
                   'the runner image %(image)s. They need a runner image built from release %(release)s or later '
                   '(its Dockerfile copies rules/bundled/); until the image is rebuilt, use a mounted rules '
                   'volume (MANUAL_SCAN_SEMGREP_RULES_VOLUME) or, if your organization may use the Semgrep Rules '
                   'License v1.0 rules, turn on Semgrep Registry rules (MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED).'),
                path=ms.SEMGREP_BUNDLED_RULES_PATH, image=image or 'MANUAL_SCAN_AGENT_IMAGE',
                release=BUNDLED_RULES_MIN_RELEASE)
        if ms.SEMGREP_LOCAL_RULES_PATH in configs:
            return LocalizedError(
                N_('Semgrep could not load its rules (exit code 7): the rules mounted at %(path)s from %(volume)s '
                   'are missing or hold no valid rule.'),
                path=ms.SEMGREP_LOCAL_RULES_PATH, volume=volume or 'MANUAL_SCAN_SEMGREP_RULES_VOLUME')
        return LocalizedError(
            N_('Semgrep could not load its rules (exit code 7): a configured rule source is missing or every rule '
               'in it is invalid. Rule sources: %(configs)s.'),
            configs=', '.join(_shown_config(config) for config in configs) or ms.SEMGREP_BUNDLED_RULES_PATH)
    msgid = SCANNER_EXIT_CODES.get(scanner, {}).get(code)
    if msgid is None and container:
        msgid = CONTAINER_EXIT_CODES.get(container, {}).get(code)
    return LocalizedError(msgid) if msgid else None


def trivy_registry_refusal(scanner, exit_code, output):
    """INT-08 part 4: a fixed sentence when a failed Trivy run's last output shows the database registry refused it
    (402 or 401), else None. The runner redacts the output before it is read here; nothing of it is repeated."""
    if scanner not in ('Trivy', 'Trivy Image') or not output or exit_code in (0, None):
        return None
    text = str(output)
    for pattern, msgid in TRIVY_REGISTRY_REFUSALS:
        if pattern.search(text):
            return LocalizedError(msgid)
    return None


def grype_database_failure(scanner, exit_code, output):
    """MS-GRYPE-01: a fixed sentence when a failed Grype run's last output shows why its database was not usable (no
    space left, too old, not downloaded), else None. The runner redacts the output before it is read here; nothing of it is
    repeated."""
    if scanner != 'Grype' or not output or exit_code in (0, None):
        return None
    text = str(output)
    for pattern, msgid in GRYPE_DB_FAILURES:
        if pattern.search(text):
            return LocalizedError(msgid)
    return None


def _failed_image_output(task, exit_code, output):
    """The redacted last output of a failed Trivy Image run, as text, when it says nothing about the vulnerability
    database and the run was not stopped by a signal; else None. The one gate of the two image sentences below."""
    if task.scanner != 'Trivy Image' or not output or exit_code in (0, None):
        return None
    try:
        code = int(exit_code)
    except (TypeError, ValueError):
        return None
    if code in _SIGKILL_CODES or code in _SIGTERM_CODES:
        return None
    text = str(output)
    if _TRIVY_DB_FAILURE.search(text):
        return None
    return text


def _image_registry_host(job, task):
    """The registry host of the job's frozen image target, never from the output; 'unknown' when it has none."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    target = snapshot.get('image_target') or next(iter(task.scope_paths or []), '')
    host = ms.normalize_registry_host(snapshot.get('image_registry_host')) or ms.image_registry_host(target)
    return host or 'unknown'


def image_registry_refusal(job, task, exit_code, output):
    """MS-07C (K4 a): one fixed sentence when a failed Trivy Image run's last output shows the registry of the image
    refused it (or has no credential for it), else None. Written on this side from the exit code and the runner's
    redacted output; no runner change. Only the registry host is in it, taken from the job's frozen image target, never
    from the output. The output is not repeated."""
    text = _failed_image_output(task, exit_code, output)
    if text is None or not _IMAGE_PULL_REFUSAL.search(text):
        return None
    return LocalizedError(IMAGE_REGISTRY_REFUSAL, host=_image_registry_host(job, task))


def image_not_found(job, task, exit_code, output):
    """MS-IMAGE-NOT-FOUND: one fixed sentence when a failed Trivy Image run's last output shows the registry has no
    such image (`MANIFEST_UNKNOWN`, `NAME_UNKNOWN`), else None. Same rules as `image_registry_refusal` (this side only,
    the host from the frozen target, the output never repeated), and a credential refusal in the same output is not this
    case: that one keeps its sentence and its retry. The stored sentence is also the marker
    `image_not_found_no_retry_errors` reads."""
    text = _failed_image_output(task, exit_code, output)
    if text is None or _IMAGE_PULL_REFUSAL.search(text) or not _IMAGE_NOT_FOUND.search(text):
        return None
    return LocalizedError(IMAGE_NOT_FOUND, host=_image_registry_host(job, task))


#: The sentence a task gets when an earlier container of its pod (or step of its runner job) failed before its scanner
#: ran; `container` is the failed one's name. A constant so MS-PUBLIC-01 finds a failed checkout by msgid.
SCAN_ENDED_BEFORE_SCANNER = N_('The scan ended before %(scanner)s could run: container %(container)s failed.')
#: The checkout container's name (`k8s_scan_job_service.checkout_container`) and the runner's checkout step's.
CHECKOUT_CONTAINER = 'checkout'
#: MS-PUBLIC-01 S7: a tokenless job whose clone failed ends without its budgeted retry, with this one sentence. Nothing
#: of git's output or the host's answer is in it.
ANONYMOUS_CLONE_FAILED = N_('The repository could not be cloned without a token: it is private, was removed or '
                            'renamed, or the host did not answer. The scan was not retried.')


#: The exit code of an argument parser that refused its arguments. The checkout step of a runner image older than
#: the `--anonymous` flag (MS-PUBLIC-01) ends with it for a job cloned without a token; so does a current image that
#: refused its own arguments, which is why the sentence names the likely cause and does not claim it.
CHECKOUT_ARGUMENTS_REFUSED_EXIT_CODE = 2
#: MS-PUBLIC-01: a tokenless job whose checkout step ended with exit code 2. Nothing of the runner's output is in it.
ANONYMOUS_CLONE_RUNNER_TOO_OLD = N_(
    'The checkout ended with exit code 2 for a clone without a token. This is usually a scan runner image older '
    'than this version, which cannot clone without a token: update the scan runner image, or add a connection for '
    '%(host)s in Integrations › Connections.')


def anonymous_clone_runner_too_old(job, container, exit_code):
    """MS-PUBLIC-01: whether a failed `container` of `job` is the checkout of a job cloned without a token that ended
    with `CHECKOUT_ARGUMENTS_REFUSED_EXIT_CODE`: what the dashboard can tell of an image that does not know `--anonymous`
    from its recorded data (the job's `clone_anonymous`, the step and its exit code). A job cloned with a token, and any
    other code or step, is not."""
    from services import manual_scan_service as ms
    return (container == CHECKOUT_CONTAINER and ms.clone_is_anonymous(job)
            and isinstance(exit_code, int) and not isinstance(exit_code, bool)
            and exit_code == CHECKOUT_ARGUMENTS_REFUSED_EXIT_CODE)


def anonymous_clone_no_retry_errors(job):
    """MS-PUBLIC-01: what the dead letter of a tokenless job says when its checkout failed: `ANONYMOUS_CLONE_FAILED`.
    None unless the job froze a tokenless clone and every task stored that it ended before its scanner could run
    because the checkout failed (read from what the reconcile pass stored, so the direct path and a runner job are read
    the same way). A checkout container that could not start (an image pull, a node) has other sentences and keeps its
    retry, and so does every other failure."""
    from services import manual_scan_service as ms
    if not ms.clone_is_anonymous(job):
        return None
    tasks = list(getattr(job, 'tasks', None) or [])
    if not tasks:
        return None
    too_old = True
    for task in tasks:
        stored = task.error_i18n if isinstance(task.error_i18n, list) else [task.error_i18n]
        if not any(isinstance(item, dict) and item.get('msgid') == SCAN_ENDED_BEFORE_SCANNER
                   and (item.get('params') or {}).get('container') == CHECKOUT_CONTAINER for item in stored):
            return None
        too_old = too_old and any(isinstance(item, dict) and item.get('msgid') == ANONYMOUS_CLONE_RUNNER_TOO_OLD
                                  for item in stored)
    if too_old:
        # The same dead letter (no retry: the same image fails the same way), but with the sentence that says what to
        # do, not the one that blames the repository.
        return [LocalizedError(ANONYMOUS_CLONE_RUNNER_TOO_OLD, host=job.scm_host)]
    return [LocalizedError(ANONYMOUS_CLONE_FAILED)]


def image_not_found_no_retry_errors(job):
    """What the dead letter of a job says when its Trivy Image task failed because the registry has no such image: the
    sentence the task stored, then why there was no retry (the same address is missing again). None unless every task of
    the job stored `IMAGE_NOT_FOUND` (every other failure of the step keeps its budgeted retry). Read from what the callback
    stored, so it needs no output and the same rule serves a job that failed on the direct path and one a runner ran."""
    found = None
    for task in getattr(job, 'tasks', None) or []:
        marker = None
        if getattr(task, 'scanner', None) == 'Trivy Image':
            stored = task.error_i18n if isinstance(task.error_i18n, list) else [task.error_i18n]
            marker = next((item for item in stored
                           if isinstance(item, dict) and item.get('msgid') == IMAGE_NOT_FOUND), None)
        if marker is None:
            # Organizer decision: a job is ended without its retry only when every task of it failed this way. A job
            # that also carries a task which failed for another reason (a repository scan next to the image scan)
            # keeps its retry: that task may pass the second time.
            return None
        found = found or marker
    if found is None:
        return None
    return [LocalizedError(IMAGE_NOT_FOUND, **(found.get('params') or {})),
            LocalizedError(IMAGE_NOT_FOUND_NO_RETRY)]


def _scanner_output_error(output, secrets=()):
    """The scanner's last lines as one sentence, redacted again here (the runner redacts first) and bounded. `secrets`
    are masked too (manual scan 07-2: the build sandbox's registry credential)."""
    from services.scan_log_service import redact_log
    text = ' '.join(redact_log(output, secret=list(secrets)).split())[-SCANNER_OUTPUT_CHARS:].strip()
    if not text:
        return None
    return LocalizedError(N_('The scanner\'s last output: %(output)s'), output=text)


def scanner_failure_errors(job, task, exit_code, *, output=None):
    """The sentences a task stores when its scanner exited `exit_code` (the callback's no-report delivery, or a
    report delivered with a failure code): what the code means, when known, and the scanner's last output."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    errors = []
    auth = getattr(task, 'dast_auth', None) if task.scanner == 'ZAP' else None
    from services.dast_login_service import AUTH_FAILURES
    if auth in AUTH_FAILURES and str(exit_code).strip() == '78':
        # DAST-20-D: the target answered, but the scan login did not work; that sentence replaces "did not answer".
        errors.append(LocalizedError(AUTH_FAILURES[auth]))
        return errors
    missing = image_not_found(job, task, exit_code, output)
    if missing is not None:
        # MS-IMAGE-NOT-FOUND: the registry has no such image. Neither the exit code's generic sentence (it names the
        # vulnerability database) nor the registry's text is shown: this sentence stands alone.
        return [missing]
    explanation = explain_exit_code(
        task.scanner, exit_code, configs=semgrep_configs_of(job),
        image=short_image(task.image, task.image_digest), volume=snapshot.get('semgrep_rules_volume'))
    if explanation is not None:
        errors.append(explanation)
    if task.scanner == 'Semgrep':
        errors.append(semgrep_rule_source(semgrep_configs_of(job), snapshot.get('semgrep_rules_volume')))
    if task.scanner == 'ZAP' and str(exit_code).strip() == '79' and output:
        # DAST-20-E-F1: run-scanner's document refusal, whole and translated (its last output keeps 300 characters,
        # which cut NOTHING_TO_SCAN at the front). Any other output is shown below as it came.
        from services.dast_api_spec import runner_refusal
        whole = runner_refusal(output)
        if whole is not None:
            errors.append(whole)
            return errors
    image_refusal = image_registry_refusal(job, task, exit_code, output)
    refusal = (image_refusal or trivy_registry_refusal(task.scanner, exit_code, output)
               or grype_database_failure(task.scanner, exit_code, output))
    if refusal is not None:
        errors.append(refusal)
    # MS-07C: the registry's refusal is the fixed sentence above; the scanner's output stays in the log viewer.
    if output and image_refusal is None:
        secrets = ()
        if task.scanner in ('Dependency-Check', 'Trivy Image') or (
                task.scanner == 'Trivy' and 'build_nuget_registries' in snapshot):
            # Manual scan 07-2: exit 79 carries the build sandbox's first reason, written where build code ran.
            # MS-07C: and the image registry credential, which Trivy Image runs next to.
            from services.scan_log_service import build_registry_secrets
            from services.settings_service import SettingUnreadable
            try:
                secrets = build_registry_secrets(job)
            except SettingUnreadable:
                secrets = None      # SEC-24: the credential cannot be read, so the output cannot be masked
        shown = _scanner_output_error(output, secrets) if secrets is not None else None
        if shown is not None:
            errors.append(shown)
    return errors


# ---------------------------------------------------------------------------
# A failed pod, container by container
# ---------------------------------------------------------------------------
class ContainerFailure:
    """One container of the runner pod that did not end well, as the pod's status describes it."""

    def __init__(self, container, *, exit_code=None, reason=None, waiting=False, finished_ok=False,
                 runner_job=False):
        self.container = container
        #: A pull runner's job (RUNNER-01 F9): its images are the runner's own, not MANUAL_SCAN_AGENT_IMAGE.
        self.runner_job = runner_job
        self.scanner = _SCANNER_BY_CONTAINER.get(container)
        self.exit_code = exit_code
        self.reason = reason or ''
        self.waiting = waiting
        self.finished_ok = finished_ok

    def __repr__(self):  # pragma: no cover - diagnostics only
        return f'<ContainerFailure {self.container} exit={self.exit_code} reason={self.reason!r}>'

    def sentences(self, job, task=None):
        """What this failure means, as whole sentences: the meaning of the exit code when known, else the fact."""
        name = self.scanner or self.container
        if self.waiting:
            if self.reason in IMAGE_PULL_REASONS and self.runner_job:
                return [LocalizedError(
                    N_('Container %(container)s could not start: its image could not be pulled (%(reason)s). '
                       'Check the image and its digest, and the registry access of the namespace the scan runner '
                       'creates its jobs in.'), container=self.container, reason=self.reason)]
            if self.reason in IMAGE_PULL_REASONS:
                return [LocalizedError(
                    N_('Container %(container)s could not start: the runner image could not be pulled '
                       '(%(reason)s). Check MANUAL_SCAN_AGENT_IMAGE and its digest, the registry access of the '
                       'runner namespace and, when the image comes from the intel feed\'s registry, that the feed '
                       'licence is active.'), container=self.container, reason=self.reason)]
            return [LocalizedError(
                N_('Container %(container)s could not start (%(reason)s): a Secret, a volume or the image the pod '
                   'needs is missing.'), container=self.container, reason=self.reason or 'unknown')]
        if self.reason == 'OOMKilled':
            return [LocalizedError(
                N_('Container %(container)s ran out of memory (OOMKilled, exit code %(exit_code)s); raise the '
                   'memory limit for %(name)s in Settings.'),
                container=self.container, exit_code=self.exit_code, name=name)]
        if anonymous_clone_runner_too_old(job, self.container, self.exit_code):
            return [LocalizedError(ANONYMOUS_CLONE_RUNNER_TOO_OLD, host=getattr(job, 'scm_host', None) or '')]
        snapshot = getattr(job, 'config_snapshot', None) or {}
        image = short_image(task.image, task.image_digest) if task is not None else None
        explanation = explain_exit_code(
            self.scanner, self.exit_code, configs=semgrep_configs_of(job), image=image,
            volume=snapshot.get('semgrep_rules_volume'), container=self.container)
        if explanation is not None:
            sentences = [explanation]
            if self.scanner == 'Semgrep':
                sentences.append(semgrep_rule_source(semgrep_configs_of(job), snapshot.get('semgrep_rules_volume')))
            return sentences
        return [LocalizedError(
            N_('Container %(container)s ended with exit code %(exit_code)s (%(reason)s).'),
            container=self.container, exit_code=self.exit_code, reason=self.reason or 'Error')]


def _terminated(state):
    terminated = (state or {}).get('terminated') or {}
    return terminated if terminated else None


def pod_container_failures(pod):
    """The containers of `pod` that failed or never started, in pod order (init containers first).

    A container that ended with exit code 0 is not a failure; one still `waiting` behind a failed init container
    (PodInitializing) is not either: it never ran because something before it failed, which the earlier entry says.
    """
    status = pod.get('status') or {}
    spec = pod.get('spec') or {}
    states = {}
    for entry in (status.get('initContainerStatuses') or []) + (status.get('containerStatuses') or []):
        states[entry.get('name')] = entry
    names = [c.get('name') for c in (spec.get('initContainers') or []) + (spec.get('containers') or [])]
    names += [name for name in states if name not in names]
    failures = []
    for name in names:
        entry = states.get(name) or {}
        state = entry.get('state') or {}
        terminated = _terminated(state) or _terminated(entry.get('lastState'))
        if terminated is not None:
            code = terminated.get('exitCode')
            reason = terminated.get('reason') or ''
            if code not in (0, None) or reason == 'OOMKilled':
                failures.append(ContainerFailure(name, exit_code=code, reason=reason or 'Error'))
            continue
        waiting = state.get('waiting') or {}
        reason = waiting.get('reason') or ''
        if reason and reason not in ('PodInitializing', 'ContainerCreating'):
            failures.append(ContainerFailure(name, reason=reason, waiting=True))
    return failures


def _owned_by(pod, job_uid):
    if not job_uid:
        return True
    return any(owner.get('uid') == job_uid and owner.get('kind') == 'Job' and owner.get('controller') is True
               for owner in (pod.get('metadata') or {}).get('ownerReferences') or [])


_pod_read_denied_logged = False


def read_job_pods(job, job_object, *, client, settings=None):
    """The runner pods of the job's current attempt, newest first; None when they could not be read.

    Reading pods needs `pods` get/list in the runner namespace, which the dispatcher Role grants
    (the runner manifest and the RBAC manifest of the deployment). A deployment without it keeps
    the Job condition as its message, and the refusal is logged once per process, not once per sweep.
    """
    global _pod_read_denied_logged
    settings = settings or ms.get_settings()
    namespace = job.k8s_namespace or settings.namespace
    try:
        pods = client.list_job_pods(job.id, job.attempt, namespace=namespace)
    except k8s.K8sError as exc:
        if exc.status == 403:
            if not _pod_read_denied_logged:
                _pod_read_denied_logged = True
                logger.warning('Manual scan: the dispatcher may not read pods in %s (HTTP 403); a failed scan will '
                               'show only its Kubernetes Job condition. Grant the dispatcher Role pods get/list.',
                               namespace)
        else:
            logger.warning('Manual scan job %s: the runner pods could not be read: %s', job.id, exc)
        return None
    uid = ((job_object or {}).get('metadata') or {}).get('uid')
    pods = [pod for pod in pods or [] if _owned_by(pod, uid)]
    return sorted(pods, key=lambda pod: (pod.get('metadata') or {}).get('creationTimestamp') or '', reverse=True)


class JobDiagnosis:
    """What the reconcile sweep records for a failed Job: one error for the job, one per unfinished task."""

    def __init__(self, job, failures, *, condition=None):
        self.job = job
        self.failures = list(failures)
        self.condition = condition or {}
        self._first_failed = next((f.container for f in self.failures), None)

    @property
    def deadline_exceeded(self):
        return self.condition.get('reason') == 'DeadlineExceeded'

    def failure_for(self, task):
        container = k8s.SCANNER_CONTAINER_NAMES.get(task.scanner, f'scanner-{k8s._slug(task.scanner)}')
        return next((f for f in self.failures if f.container == container), None)

    def job_errors(self):
        """The job's message: every failed container's sentences, and the deadline when Kubernetes stopped it."""
        errors = []
        if self.deadline_exceeded:
            errors.append(LocalizedError(
                N_('The Kubernetes Job ran past its active deadline and was stopped.')))
        for failure in self.failures:
            task = next((t for t in self.job.tasks if t.scanner == failure.scanner), None) if failure.scanner else None
            errors.extend(failure.sentences(self.job, task))
        return errors

    def task_errors(self, task):
        """The task's message: its own scanner's failure, or why it never ran or was never uploaded."""
        own = self.failure_for(task)
        if own is not None:
            return own.sentences(self.job, task)
        errors = []
        if self.deadline_exceeded and not self.failures:
            errors.append(LocalizedError(
                N_('The Kubernetes Job ran past its active deadline and was stopped.')))
        for failure in self.failures:
            container = k8s.SCANNER_CONTAINER_NAMES.get(task.scanner, f'scanner-{k8s._slug(task.scanner)}')
            if _ran_before(self.job, container, failure.container):
                errors.append(LocalizedError(
                    N_('%(scanner)s finished, but its report was never uploaded: container %(container)s failed '
                       'before the uploader ran.'), scanner=task.scanner, container=failure.container))
            else:
                errors.append(LocalizedError(SCAN_ENDED_BEFORE_SCANNER, scanner=task.scanner,
                                             container=failure.container))
            other = next((t for t in self.job.tasks if t.scanner == failure.scanner), None)
            errors.extend(failure.sentences(self.job, other))
        return errors


def _ran_before(job, container, failed_container):
    """Whether `container` runs before `failed_container` in the pod (init containers run in scanner order, the
    uploader last), so its own scanner had finished when the failure happened."""
    if failed_container == 'uploader':
        return True
    if failed_container == 'checkout':
        return False
    order = [k8s.SCANNER_CONTAINER_NAMES.get(t.scanner, f'scanner-{k8s._slug(t.scanner)}')
             for t in sorted(job.tasks, key=lambda t: (t.scanner or '', t.id))]
    if container in order and failed_container in order:
        return order.index(container) < order.index(failed_container)
    return False


def diagnose_failed_job(job, job_object, *, client, settings=None):
    """Read the failed Job's pod and say what failed; None when nothing more than the condition is known."""
    condition = k8s.job_condition(job_object, 'Failed') or {}
    pods = read_job_pods(job, job_object, client=client, settings=settings)
    failures = pod_container_failures(pods[0]) if pods else []
    if not failures and condition.get('reason') != 'DeadlineExceeded':
        return None
    return JobDiagnosis(job, failures, condition=condition)


def timeline_container_failures(job):
    """RUNNER-01 plan 4.7: `pod_container_failures` for a job a pull runner ran, read from the job's `stage_timeline`
    (what the runner reported per step: `{step: {started_at, finished_at, exit_code, reason}}`) instead of a pod. A step
    that ended with an exit code other than 0, or was killed for memory, is a failure; a step with no code is not. In
    the order the steps started (then by name). `reason` is the runner's word as stored: masked and cut at the state
    report."""
    timeline = getattr(job, 'stage_timeline', None)
    if not isinstance(timeline, dict):
        return []
    entries = []
    for name, entry in timeline.items():
        if not isinstance(name, str) or not isinstance(entry, dict):
            continue
        code = entry.get('exit_code')
        code = code if isinstance(code, int) and not isinstance(code, bool) else None
        reason = entry.get('reason') if isinstance(entry.get('reason'), str) else ''
        if code not in (0, None) or reason == 'OOMKilled':
            entries.append((str(entry.get('started_at') or ''), name,
                            ContainerFailure(name, exit_code=code, reason=reason or 'Error')))
    return [failure for _, _, failure in sorted(entries, key=lambda item: (item[0], item[1]))]


#: RUNNER-01 F9: the waiting reasons a Kubernetes runner gives up on (`STUCK_WAITING` of its executor) and records in the
#: stage record of the step that could not start. Matched whole against this fixed set; any other word is not read.
RUNNER_STUCK_REASONS = frozenset(('InvalidImageName', 'ErrImageNeverPull', 'CreateContainerConfigError',
                                  'ErrImagePull', 'ImagePullBackOff', 'Unschedulable'))
#: `Unschedulable` is a pod condition, not a container's waiting reason: the runner writes the word into the stage
#: record of the attempt's first step, but it is the pod that could not start, so its sentence names no container.
RUNNER_UNSCHEDULABLE = 'Unschedulable'


class _PodUnschedulable(ContainerFailure):
    """The `ContainerFailure` of a pod no node could take (`RUNNER_UNSCHEDULABLE`): the step name is only where the runner
    put the word."""

    def sentences(self, job, task=None):
        return [LocalizedError(
            N_('No node could take the scan\'s pod, so it did not start. Check the resource requests of the scan and '
               'the volumes it names.'))]


def waiting_failure(container, reason, *, runner_job):
    """The `ContainerFailure` of a pod that could not start, for `reason` a word of `RUNNER_STUCK_REASONS` (the
    caller matched it whole): `_PodUnschedulable` for `Unschedulable`, else a waiting container's. Used for a runner's
    job (`runner_start_failure`) and for a direct job (`scan_stuck_pod_service`, MS-DIRECT-STUCK-01)."""
    if reason == RUNNER_UNSCHEDULABLE:
        return _PodUnschedulable(container, reason=reason, waiting=True, runner_job=runner_job)
    return ContainerFailure(container, reason=reason, waiting=True, runner_job=runner_job)


def runner_start_failure(job):
    """RUNNER-01 F9: the `ContainerFailure` of the step a Kubernetes runner could not start, for a job whose runner
    reported `executor_error`; None for any other job, failure word or record.

    The stage record of such a step is `{reason: <waiting reason>}` with no exit code and no finish time. The reason must
    be one of `RUNNER_STUCK_REASONS` and the step a step name of the attempt (`runner_lease_service.step_names`); the
    first such step by name wins. The sentence is the direct path's own for the same
    waiting reason (`ContainerFailure.sentences`), except for an image that could not be pulled: the direct path's
    sentence names MANUAL_SCAN_AGENT_IMAGE and the feed, a runner's images are its own. `Unschedulable` (the pod, not a
    step) has its own sentence that names no container. Nothing the runner wrote is shown: only the fixed set's word and
    the dashboard's own step name reach the text."""
    from services import runner_lease_service as lease_service
    from services import runner_protocol as protocol
    if not ms.runner_attempt(job) or job.runner_state != protocol.STATE_FAILED \
            or job.runner_failure_reason != protocol.REASON_EXECUTOR_ERROR:
        return None
    timeline = getattr(job, 'stage_timeline', None)
    if not isinstance(timeline, dict):
        return None
    steps = lease_service.step_names(job)
    for name in sorted(n for n in timeline if isinstance(n, str)):
        entry = timeline[name]
        if name not in steps or not isinstance(entry, dict):
            continue
        reason = entry.get('reason')
        if isinstance(reason, str) and reason in RUNNER_STUCK_REASONS and entry.get('exit_code') is None and not entry.get('finished_at'):
            return waiting_failure(name, reason, runner_job=True)
    return None


def diagnose_runner_failure(job):
    """`diagnose_failed_job` for a job a pull runner ran (no pod, no Job condition): the failed steps of its
    `stage_timeline`; None when no step failed."""
    failures = timeline_container_failures(job)
    if not failures:
        return None
    return JobDiagnosis(job, failures)


# ---------------------------------------------------------------------------
# The bundled rules and the configured runner image
# ---------------------------------------------------------------------------
def bundled_rules_evidence(session, settings=None):
    """What the scans so far say about the configured runner image and the bundled open rules (AIR-08).

    The application cannot read the image; it can read its own scans on that image's digest. A succeeded Semgrep task
    whose rule version starts with `bundled@` (the runner writes it when the bundled rules ran) proves the image
    carries them: `verified`. A Semgrep task that exited 7 with the bundled rules among its sources proves it does not:
    `missing`. Otherwise `unknown`. One or two indexed-enough queries over `manual_scan_task`; never a network call.
    """
    from models.manual_scan import ManualScanTask
    settings = settings or ms.get_settings()
    try:
        ref = k8s.agent_image(settings)
    except ms.ManualScanError:
        return {'state': 'unknown', 'image': None, 'digest': None, 'job_id': None}
    image, _, digest = str(ref).partition('@')
    result = {'state': 'unknown', 'image': image, 'digest': digest, 'job_id': None}
    if not digest:
        return result
    base = session.query(ManualScanTask).filter(ManualScanTask.scanner == 'Semgrep',
                                                ManualScanTask.image_digest == digest)
    verified = (base.filter(ManualScanTask.status == ManualScanTask.STATUS_SUCCEEDED,
                            ManualScanTask.ruleset_version.like('bundled@%'))
                .order_by(ManualScanTask.id.desc()).first())
    if verified is not None:
        return dict(result, state='verified', job_id=verified.job_id)
    for task in (base.filter(ManualScanTask.exit_code == _SEMGREP_MISSING_CONFIG)
                 .order_by(ManualScanTask.id.desc()).limit(5).all()):
        if ms.SEMGREP_BUNDLED_RULES_PATH in semgrep_configs_of(task.job):
            return dict(result, state='missing', job_id=task.job_id)
    return result


# ---------------------------------------------------------------------------
# The build sandbox's account of its modules (manual scan 07-2, plan section 1.7)
# ---------------------------------------------------------------------------
#: `resolve.json` is written inside the build sandbox, where repository build code runs: everything read from it is
#: untrusted text. The schema (organizer, 2026-10-10, the contract the 07-3 runner reads too): `modules` is a list; each
#: module has a non-empty `path` ("." for the root), a `tool` (`maven` or `gradle`) and a `status`
#: (BUILD_MODULE_STATUSES); every other field is optional. A refusal of the whole workspace (`workspace_too_large`) is
#: the top-level `status: "refused"` with its `reason` and `modules: []`. An artifact that does not match reads as
#: "nothing resolved". The summary is derived here; the runner sends none.
BUILD_MODULE_STATUSES = ('resolved', 'failed', 'timed_out', 'refused')
BUILD_MODULE_TOOLS = ('maven', 'gradle', 'dotnet')
BUILD_RESOLUTION_MAX_BYTES = 1024 * 1024
#: MS-07N: a .NET solution has a module per project (the acceptance target has 105; the sandbox writes at most 500).
BUILD_RESOLUTION_MAX_MODULES = 1000
BUILD_RESOLUTION_MAX_TEXT = 300
BUILD_RESOLUTION_MAX_HOSTS = 10
#: MS-07-F1: what the sandbox says about a sibling stub (`resolve.json` `stub_notes`). Only these three codes are read, and
#: only a coordinate of the shape the sandbox accepts; the page has a fixed sentence per code and never shows any other text
#: of the entry.
BUILD_STUB_NOTE_CODES = ('shadowed_by_registry', 'stub_probe_limit', 'stub_probe_failed')
#: MS-07-F1-F (R6): the two codes that say a module of the repository could not be checked against the registry. The scan
#: still finishes, but its build is not shown as complete (`complete` is False and `unchecked` counts the modules), like a
#: module that did not resolve. `shadowed_by_registry` is not one of them: the real artifact was resolved.
BUILD_STUB_UNCHECKED_CODES = ('stub_probe_limit', 'stub_probe_failed')
BUILD_STUB_NOTE_MAX = 200
_STUB_COORDINATE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.+-]*(?::[A-Za-z0-9_][A-Za-z0-9_.+-]*){2}')

#: INT-09-MVN-SEEDS: the plain-coordinate rule of the scanner data updater (`scan-runner/scanner_data_update.py`
#: `_MAVEN_GROUP/_ARTIFACT/_VERSION` and `maven_coordinate`), copied because the application does not import runner
#: code; `tests/test_int_09_mvn_seeds_callback.py` loads that file and pins the three patterns equal. A coordinate that
#: passes can become a path and a request in the updater and nothing else, which is why the callback keeps only these.
MAVEN_PLAIN_GROUP = re.compile(r'\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\Z')
MAVEN_PLAIN_ARTIFACT = re.compile(r'\A[A-Za-z0-9_][A-Za-z0-9_.-]*\Z')
MAVEN_PLAIN_VERSION = re.compile(r'\A[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z')
#: The longest label `maven_coordinate` allows: 200 + 200 + 100 characters and two colons.
MAVEN_PLAIN_LABEL_MAX = 503


def maven_plain_coordinate(text):
    """`(groupId, artifactId, version)` when `text` is exactly `group:artifact:version` with every part a plain Maven
    coordinate (the updater's rule: letters, digits, `_`, `-`, `.`, `+` in a version; no `..` in the artifact or the
    version; no empty group segment; 200 / 200 / 100 characters at most); None for anything else, a non-string
    included."""
    if not isinstance(text, str) or len(text) > MAVEN_PLAIN_LABEL_MAX:
        return None
    parts = text.split(':')
    if len(parts) != 3:
        return None
    group, artifact, version = parts
    if len(group) > 200 or len(artifact) > 200 or len(version) > 100:
        return None
    if not (MAVEN_PLAIN_GROUP.fullmatch(group) and MAVEN_PLAIN_ARTIFACT.fullmatch(artifact)
            and MAVEN_PLAIN_VERSION.fullmatch(version)) or '..' in artifact or '..' in version:
        return None
    return group, artifact, version


def _bounded_text(value, limit=BUILD_RESOLUTION_MAX_TEXT):
    if value is None:
        return ''
    # A JSON string may hold a lone surrogate (`"\\ud800"`): UTF-8 cannot encode it and the page would answer 500 (MS07-09).
    text = ' '.join(str(value).encode('utf-8', 'replace').decode('utf-8').split())
    return text[:limit]


def _bounded_number(value, kind=int):
    if isinstance(value, bool):
        return None
    try:
        number = kind(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if number != number or number < 0:
        return None
    return number


def _valid_module(item):
    return (isinstance(item, dict) and isinstance(item.get('path'), str) and item['path'].strip() != ''
            and item.get('tool') in BUILD_MODULE_TOOLS and item.get('status') in BUILD_MODULE_STATUSES)


def _stub_notes(raw):
    """The valid `stub_notes` of a resolve.json, as {'code', 'coordinate', 'path'} (the codes this page knows, a coordinate of
    the sandbox's own shape, at most BUILD_STUB_NOTE_MAX); anything else in the list is dropped."""
    notes = []
    for item in (raw if isinstance(raw, list) else [])[:BUILD_STUB_NOTE_MAX]:
        if not isinstance(item, dict) or item.get('code') not in BUILD_STUB_NOTE_CODES:
            continue
        coordinate = item.get('coordinate')
        if not (isinstance(coordinate, str) and len(coordinate) <= 300 and _STUB_COORDINATE.fullmatch(coordinate)):
            continue
        notes.append({'code': item['code'], 'coordinate': coordinate, 'path': _bounded_text(item.get('path'))})
    return notes


#: MS-07N: the ecosystem a module's `tool` stands for, to read `SANDBOX_CONSUMERS` (which scanner reads what).
BUILD_TOOL_ECOSYSTEMS = {'maven': 'maven', 'gradle': 'gradle', 'dotnet': 'nuget'}


def _consumes(scanner, ecosystem):
    from services.manual_scan_scm_service import SANDBOX_CONSUMERS
    return scanner in SANDBOX_CONSUMERS.get(ecosystem, ())


def build_resolution_summary(artifact_text, scanner=None):
    """The scan page's view of a `build_resolution` artifact, or None when the task has none at all:

    {'readable', 'refused', 'reason', 'modules', 'total', 'resolved', 'failed', 'unchecked', 'complete',
    'tool_versions', 'registry_profile', 'mirror_host', 'stub_notes'}

    `failed` counts the modules whose status is failed, timed_out or refused. `unchecked` counts the stub notes that say a
    module of the repository could not be checked against the registry (`stub_probe_limit`, `stub_probe_failed`; MS-07-F1-F).
    `complete` is True only for a readable account in which every module resolved (or that names no module at all) and
    none was left unchecked: anything else (an empty or unreadable file, a file outside the schema, a refused workspace, a
    module that did not resolve or could not be checked) is not a clean build and the page says so. Each module is
    {'path', 'tool', 'status', 'artifacts', 'duration_s', 'reason', 'foreign_hosts'}, bounded; at most
    BUILD_RESOLUTION_MAX_MODULES are listed, all are counted.

    With `scanner` (a task's scanner) only the modules that scanner reads the result of are read and counted
    (`SANDBOX_CONSUMERS`: Dependency-Check maven and gradle, Trivy .NET), like the runner's own count; the stub notes
    belong to the Maven side and the .NET keys to Trivy, so a task never reads the other's state as its own. Without it,
    every module counts."""
    if artifact_text is None:
        return None
    text = str(artifact_text)
    unread = {'readable': False, 'refused': False, 'reason': '', 'modules': [], 'total': 0, 'resolved': 0,
              'failed': 0, 'unchecked': 0, 'complete': False, 'tool_versions': {}, 'registry_profile': '',
              'mirror_host': '', 'stub_notes': []}
    if not text.strip() or len(text) > BUILD_RESOLUTION_MAX_BYTES:
        return unread
    try:
        import json
        data = json.loads(text)
    except ValueError:
        return unread
    if not isinstance(data, dict) or not isinstance(data.get('modules'), list):
        return unread
    top_status = data.get('status')
    if top_status is not None and top_status != 'refused':
        return unread
    if not all(_valid_module(item) for item in data['modules']):
        return unread
    refused = top_status == 'refused'
    if refused and data['modules']:
        return unread
    if scanner is None:
        mine, reads_jvm, reads_dotnet = data['modules'], True, True
    else:
        mine = [item for item in data['modules'] if _consumes(scanner, BUILD_TOOL_ECOSYSTEMS[item['tool']])]
        reads_jvm = _consumes(scanner, 'maven') or _consumes(scanner, 'gradle')
        reads_dotnet = _consumes(scanner, 'nuget')
    modules = []
    for item in mine[:BUILD_RESOLUTION_MAX_MODULES]:
        hosts = item.get('foreign_hosts') if isinstance(item.get('foreign_hosts'), list) else []
        modules.append({
            'path': _bounded_text(item['path']),
            'tool': item['tool'],
            'status': item['status'],
            'artifacts': _bounded_number(item.get('artifacts')),
            'duration_s': _bounded_number(item.get('duration_s'), float),
            'reason': _bounded_text(item.get('reason')),
            'foreign_hosts': [_bounded_text(host, 100) for host in hosts[:BUILD_RESOLUTION_MAX_HOSTS]],
        })
        if item['tool'] == 'dotnet':
            # MS-07N: what the page lists under a .NET project; a Maven or Gradle module keeps its old keys.
            modules[-1].update(_dotnet_module_extras(item))
    resolved = sum(1 for item in mine if item['status'] == 'resolved')
    total = len(mine)
    stub_notes = [] if refused or not reads_jvm else _stub_notes(data.get('stub_notes'))
    unchecked = sum(1 for note in stub_notes if note['code'] in BUILD_STUB_UNCHECKED_CODES)
    versions = data.get('tool_versions') if isinstance(data.get('tool_versions'), dict) else {}
    # MS-07N: a feed no profile covered was refused (K6 a): the build is not complete even if every module resolved.
    nuget = _nuget_extras(data)
    if not reads_dotnet:
        nuget = dict(nuget, present=False, nuget_unknown=0)
    summary = {
        'readable': True,
        'refused': refused,
        'reason': _bounded_text(data.get('reason')) if refused else '',
        'modules': modules,
        'total': total,
        'resolved': resolved,
        'failed': total - resolved,
        'unchecked': unchecked,
        'complete': not refused and resolved == total and not unchecked and not nuget['nuget_unknown'],
        'tool_versions': {_bounded_text(key, 20): _bounded_text(value, 40) for key, value in list(versions.items())[:5]},
        'registry_profile': _bounded_text(data.get('registry_profile'), 120),
        'mirror_host': _bounded_text(data.get('mirror_host'), 255),
        'stub_notes': stub_notes,
    }
    if nuget['present']:
        # MS-07N: only for a document that restored .NET projects, so a Maven or Gradle account reads as before.
        summary.update({key: value for key, value in nuget.items() if key != 'present'})
    return summary


# ---------------------------------------------------------------------------
# MS-07N: the .NET part of `resolve.json` (plan sections 2, 3.2 and 5; written by the sandbox, 07N-1)
# ---------------------------------------------------------------------------
#: A restore hook's kind as the sandbox's `restore_hooks()` names it (plan V1): a target hooked on restore, a hook
#: attribute whose value is a property (`$(...)`, "unknown"), an `<Exec>`, a `<UsingTask>`, an `<Import>` from outside the
#: tree. Anything else reads as `other`.
RESTORE_HOOK_KINDS = ('target', 'unknown', 'exec', 'using_task', 'import')
BUILD_RESTORE_HOOK_MAX = 20
BUILD_NUGET_SOURCE_MAX = 50
NUGET_SOURCE_STATUSES = ('mapped', 'unknown', 'disabled')
#: A host as the page shows it: a DNS name or an address with an optional port; anything else is not shown.
_HOST = re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,253})(?::[0-9]{1,5})?')
_TFM = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+-]{0,39}')


def reason_code(reason):
    """The code a sandbox `reason` starts with (`<code>` or `<code>: <detail>`), '' for none."""
    return str(reason or '').split(':', 1)[0].strip()


def plain_host(value):
    """`value`, lower case, when it is a plain host (`_HOST`), else ''. Repository text: shown autoescaped, never
    linked."""
    text = str(value or '').strip().lower()
    return text if len(text) <= 260 and _HOST.fullmatch(text) else ''


#: The printable text of a path or directory the sandbox names in an `unknown_feed` detail is shown only up to this long.
BUILD_DETAIL_PATH_MAX = 200
_LOCAL_PATH_DETAIL = re.compile(r'local path (.+)', re.DOTALL)
_CONFIG_UNREADABLE_DETAIL = re.compile(r'the NuGet\.Config in (.+) could not be read', re.DOTALL)
_NO_SOURCE_DETAIL = 'the NuGet configuration leaves no package source'


def safe_display_path(value):
    """`value` when it is a path or directory fit to show (a string, printable, no control or line-break character, not
    blank, at most BUILD_DETAIL_PATH_MAX characters), else ''. Repository text: shown autoescaped, never linked."""
    if not isinstance(value, str) or not value.strip() or len(value) > BUILD_DETAIL_PATH_MAX or not value.isprintable():
        return ''
    return value


def unknown_feed_detail(reason):
    """What an `unknown_feed` reason's detail is, as (kind, value): `host` (a plain host), `local_path` (a folder outside
    the copy; the path when it is fit to show), `config_unreadable` (a NuGet.Config the sandbox could not read; its
    directory when fit to show), `no_source` (the configuration leaves no package source) or `other` (anything else;
    the text is dropped). Never the raw text."""
    text = str(reason or '')
    detail = text.split(':', 1)[1].strip() if ':' in text else ''
    if len(detail) > 2 * BUILD_DETAIL_PATH_MAX + 100:
        return 'other', ''
    host = plain_host(detail)
    if host:
        return 'host', host
    match = _LOCAL_PATH_DETAIL.fullmatch(detail)
    if match:
        return 'local_path', safe_display_path(match.group(1))
    match = _CONFIG_UNREADABLE_DETAIL.fullmatch(detail)
    if match:
        return 'config_unreadable', safe_display_path(match.group(1))
    if detail == _NO_SOURCE_DETAIL:
        return 'no_source', ''
    return 'other', ''


def _dotnet_module_extras(item):
    """A .NET module's `restore_hooks` ([{file, target, kind}], bounded; K1 a: listed, not refused), `target_frameworks`,
    its reason's code and, for `unknown_feed`, the feed's host (a plain host or '')."""
    raw_hooks = item.get('restore_hooks') if isinstance(item.get('restore_hooks'), list) else []
    hooks = []
    for hook in raw_hooks[:BUILD_RESTORE_HOOK_MAX]:
        if not isinstance(hook, dict):
            continue
        hooks.append({'file': _bounded_text(hook.get('file'), 200), 'target': _bounded_text(hook.get('target'), 120),
                      'kind': hook.get('kind') if hook.get('kind') in RESTORE_HOOK_KINDS else 'other'})
    raw_frameworks = item.get('target_frameworks') if isinstance(item.get('target_frameworks'), list) else []
    frameworks = [value for value in raw_frameworks[:10] if isinstance(value, str) and _TFM.fullmatch(value)]
    code = reason_code(item.get('reason'))
    kind, value = unknown_feed_detail(item.get('reason')) if code == 'unknown_feed' else ('', '')
    return {'restore_hooks': hooks, 'restore_hooks_total': len(raw_hooks), 'target_frameworks': frameworks,
            'reason_code': code, 'reason_host': value if kind == 'host' else '', 'reason_kind': kind,
            'reason_path': value if kind in ('local_path', 'config_unreadable') else ''}


def _nuget_extras(data):
    """The top-level .NET keys of a resolve.json, bounded: `sdk` ({used, pinned, pin_honoured}), `nuget_sources`
    ([{host, profile, status}]), `restore_roots` ([{path, projects, exit_code}]), `removed_response_files` (a count), the
    workspace refusal's code and host, and `nuget_unknown` (how many sources no profile covered). `present` is False for a
    document without any of them (a Maven or Gradle account)."""
    refusal_code = reason_code(data.get('reason')) if data.get('status') == 'refused' else ''
    # A workspace refused for `unknown_feed` is a .NET account even when no source was recorded (a configuration that
    # leaves no package source writes none), so its refusal detail must still reach the page.
    present = refusal_code == 'unknown_feed' or any(
        key in data for key in ('sdk', 'nuget_sources', 'restore_roots', 'removed_response_files')) or any(
        isinstance(item, dict) and item.get('tool') == 'dotnet' for item in data.get('modules') or [])
    sdk_raw = data.get('sdk') if isinstance(data.get('sdk'), dict) else {}
    sdk = {'used': _bounded_text(sdk_raw.get('used'), 40), 'pinned': _bounded_text(sdk_raw.get('pinned'), 40),
           'pin_honoured': sdk_raw.get('pin_honoured') is not False}
    sources = []
    raw_sources = data.get('nuget_sources') if isinstance(data.get('nuget_sources'), list) else []
    for item in raw_sources[:BUILD_NUGET_SOURCE_MAX]:
        if not isinstance(item, dict) or item.get('status') not in NUGET_SOURCE_STATUSES:
            continue
        profile = item.get('profile_id')
        if profile == 'public':
            shown = 'public'
        elif isinstance(profile, int) and not isinstance(profile, bool) and profile > 0:
            shown = str(profile)
        else:
            shown = ''
        entry = {'host': plain_host(item.get('host')), 'profile': shown, 'status': item['status']}
        if item['status'] == 'mapped' and profile is None:
            # A local folder inside the copy: mapped, but through no profile and not the public feed; never unknown.
            entry.update({'local': True, 'path': safe_display_path(item.get('path'))})
        sources.append(entry)
    roots = []
    raw_roots = data.get('restore_roots') if isinstance(data.get('restore_roots'), list) else []
    for item in raw_roots[:BUILD_RESOLUTION_MAX_MODULES]:
        if isinstance(item, dict):
            code = item.get('exit_code')
            roots.append({'path': _bounded_text(item.get('path')), 'projects': _bounded_number(item.get('projects')),
                          'exit_code': code if isinstance(code, int) and not isinstance(code, bool) else None})
    removed = data.get('removed_response_files')
    removed_count = len(removed) if isinstance(removed, list) else (_bounded_number(removed) or 0)
    refusal_kind, refusal_value = (unknown_feed_detail(data.get('reason')) if refusal_code == 'unknown_feed'
                                   else ('', ''))
    return {'present': present, 'sdk': sdk, 'nuget_sources': sources, 'restore_roots': roots,
            'removed_response_files': removed_count, 'refusal_code': refusal_code,
            'refusal_host': refusal_value if refusal_kind == 'host' else '', 'refusal_kind': refusal_kind,
            'refusal_path': refusal_value if refusal_kind in ('local_path', 'config_unreadable') else '',
            'nuget_unknown': sum(1 for item in sources if item['status'] == 'unknown')}


#: MS-07N plan section 5: one fixed sentence per reason code the sandbox writes for a module (or a refused workspace).
#: The detail after the code is the tool's own text and is never shown; `unknown_feed` names the feed's host, checked as a
#: plain host first (K6 a).
BUILD_REASON_SENTENCES = {
    'source_unreachable': N_('A package source could not be reached or refused the credential (NU1301).'),
    'package_not_found': N_('A package or version was not found in the configured sources (NU1101, NU1102 or '
                            'NU1100).'),
    'sdk_incompatible': N_('The project needs a .NET SDK the build sandbox does not have.'),
    'msbuild_sdk_unresolved': N_('An MSBuild SDK the project names could not be resolved from the feeds (MSB4236).'),
    'workload_missing': N_('The project needs a .NET workload, which the build sandbox does not install '
                           '(NETSDK1147).'),
    'lock_file_missing': N_('The restore ended without an error but wrote no packages.lock.json for the project.'),
    'unknown_feed': N_('The repository restores from a feed no usable NuGet registry profile covers, so it was '
                       'refused. Add a profile for it under Package Registries (https, with no authentication or '
                       'basic).'),
    'restore_hooks_refused': N_('The project hooks repository code on restore, which this installation refuses.'),
    'too_many_modules': N_('The scope has more projects than the build sandbox restores in one run.'),
    'invalid_path': N_('A project path cannot be represented safely, so the project was refused.'),
    'timeout': N_('The restore did not finish within the time the build sandbox allows.'),
    # REG-CA-01 part 4: the registry CA the application hands the sandbox (`--ca-file`) could not be used.
    'ca_file_missing': N_('The build sandbox could not read the registry CA file it was given. Check the Corporate CA '
                          '(PEM) field of the registry profile, then scan again.'),
    'ca_file_invalid': N_('The registry CA file the build sandbox was given is not a list of PEM certificates. Check '
                          'the Corporate CA (PEM) field of the registry profile: the CA must be PEM certificates, '
                          'never a private key.'),
}
#: REG-CA-01 part 4: a sandbox that refused with `invalid_arguments` for a Job whose snapshot carries a registry CA
#: Secret is, in practice, an image that predates `--ca-file`; without a CA the code keeps its plain reading.
BUILD_REASON_OLD_IMAGE_CA = N_('The build sandbox image predates registry CA support, so it refused the CA this '
                               'profile gives it. An administrator must install the current sandbox image '
                               '(MANUAL_SCAN_BUILD_IMAGE) or remove the CA from the registry profile.')
BUILD_REASON_UNKNOWN_FEED_HOST = N_('The repository restores from %(host)s, a feed no usable NuGet registry profile '
                                    'covers, so it was refused. Add a profile for it under Package Registries (https, '
                                    'with no authentication or basic).')


BUILD_REASON_UNKNOWN_FEED_LOCAL = N_('The repository restores from a local folder outside its own copy (%(path)s), '
                                     'which the build sandbox cannot use, so the project was refused.')
BUILD_REASON_UNKNOWN_FEED_LOCAL_NO_PATH = N_('The repository restores from a local folder outside its own copy, which '
                                             'the build sandbox cannot use, so the project was refused.')
BUILD_REASON_UNKNOWN_FEED_CONFIG = N_('The NuGet.Config in %(path)s could not be read, so the project was refused. '
                                      'Fix the file or remove it and scan again.')
BUILD_REASON_UNKNOWN_FEED_CONFIG_NO_PATH = N_('A NuGet.Config of the repository could not be read, so the project was '
                                              'refused. Fix the file or remove it and scan again.')
BUILD_REASON_UNKNOWN_FEED_NO_SOURCE = N_('The NuGet configuration of the project leaves no package source, so it was '
                                         'refused. Check that its NuGet.Config files do not clear every source.')


def build_reason_message(code, host='', kind='', path='', registry_ca=False):
    """A .NET module's (or refused workspace's) reason code as a LocalizedError with a fixed sentence
    (`user_message()` on a page), or None when the code has none (the page then shows the code alone). For
    `unknown_feed`, `kind` ('host', 'local_path', 'config_unreadable', 'no_source'; see `unknown_feed_detail`) picks the
    sentence; a host, path or directory is named only after the same check as the summary's, anything else gets the
    generic sentence. `registry_ca` is True for a Job whose snapshot names a registry CA Secret: `invalid_arguments` then
    reads as the old-image sentence (the sandbox did not know `--ca-file`)."""
    if code == 'invalid_arguments' and registry_ca:
        return LocalizedError(BUILD_REASON_OLD_IMAGE_CA)
    if code == 'unknown_feed':
        shown_path = safe_display_path(path)
        if kind == 'local_path':
            return (LocalizedError(BUILD_REASON_UNKNOWN_FEED_LOCAL, path=shown_path) if shown_path
                    else LocalizedError(BUILD_REASON_UNKNOWN_FEED_LOCAL_NO_PATH))
        if kind == 'config_unreadable':
            return (LocalizedError(BUILD_REASON_UNKNOWN_FEED_CONFIG, path=shown_path) if shown_path
                    else LocalizedError(BUILD_REASON_UNKNOWN_FEED_CONFIG_NO_PATH))
        if kind == 'no_source':
            return LocalizedError(BUILD_REASON_UNKNOWN_FEED_NO_SOURCE)
        if kind in ('', 'host') and plain_host(host):
            return LocalizedError(BUILD_REASON_UNKNOWN_FEED_HOST, host=plain_host(host))
    if code in BUILD_REASON_SENTENCES:
        return LocalizedError(BUILD_REASON_SENTENCES[code])
    return None


#: What the page says of a build-required manifest the sandbox has no tool for (`MANIFEST_PROFILES`: `go.work`).
UNRESOLVABLE_REASON = 'unsupported_ecosystem: the build sandbox resolves Maven, Gradle and NuGet only'


def with_unresolvable_manifests(summary, scope_snapshot):
    """`build_resolution_summary`'s result with the scope's build-required manifests that no sandbox resolves (.NET,
    `go.work`) added as refused modules, so a mixed scope reads as incomplete, not as a clean Maven build. The run is not
    refused: Dependency-Check still scans what the sandbox resolved. `summary` is returned as it is when it is None or
    unreadable, and the entries are bounded like the sandbox's own."""
    if not summary or not summary.get('readable'):
        return summary
    from services.manual_scan_scm_service import SANDBOX_ECOSYSTEMS
    extra = [m for m in ((scope_snapshot or {}).get('build_required') or [])
             if isinstance(m, dict) and m.get('ecosystem') not in SANDBOX_ECOSYSTEMS and m.get('path')]
    if not extra:
        return summary
    room = max(0, BUILD_RESOLUTION_MAX_MODULES - len(summary['modules']))
    modules = list(summary['modules']) + [
        {'path': _bounded_text(m['path']), 'tool': _bounded_text(m.get('ecosystem'), 20), 'status': 'refused',
         'artifacts': None, 'duration_s': None, 'reason': UNRESOLVABLE_REASON, 'foreign_hosts': []}
        for m in extra[:room]]
    return dict(summary, modules=modules, total=summary['total'] + len(extra), failed=summary['failed'] + len(extra),
                complete=False)
