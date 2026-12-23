"""Manual scan contracts (Phase 01).

This module owns the things every other part of the feature has to agree on:

* the job state machine, including which transitions are legal and which
  terminal state wins a race;
* the single-active-job-per-Environment reservation, which is an INSERT against
  a primary key rather than a check-then-insert;
* scope normalization -- the only place user-supplied paths are allowed to
  become scan arguments;
* SCM target validation -- the stored GitLab URI decides where a job may clone
  from, never a request parameter;
* the job-scoped callback credential, which is a separate mechanism from
  `ApiToken` on purpose (see `ManualScanCredential`).

The rules here are deliberately small and testable. Nothing in this module
talks to Kubernetes or to GitLab; the two things that cannot be unit-tested
without a cluster and a GitLab are behind `services.manual_scan_scm_service`
and `services.k8s_scan_job_service`, both of which accept an injected client.
"""

import functools
import hashlib
import hmac
import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from flask_babel import gettext, lazy_gettext, lazy_pgettext

from models import db
from models.manual_scan import (
    ManualScanJob, ManualScanTask, ManualScanReport,
    ManualScanCredential, ManualScanActiveSlot,
)
from models.native import NativeEnvironment
from services.settings_service import SettingsService, SettingUnreadable, parse_bool
from services.setting_registry import K8S_PVC_REF, K8S_VOLUME_REF, default_of
from utils.errors import LocalizedError, N_

logger = logging.getLogger(__name__)

#: Immutable container image reference with pinned sha256 digest. Whitespace,
#: extra ``@`` components and trailing newlines are rejected before the value
#: reaches either Kubernetes or the scanner argv.
_SHA256_IMAGE_REF_RE = re.compile(r'^[^\s@]+@sha256:[0-9a-fA-F]{64}\Z')

#: MS-RUN-DEV-01: the Project access levels that may START a manual scan (the Run scan form, its scope check, "Run
#: now" of a saved definition, the Project page's Run scan item). `routes/manual_scans.MAINTAINER_LEVELS` still
#: decides cancelling, retrying, schedules and writing definitions; the API keeps its token scopes.
SCAN_START_LEVELS = ('developer', 'maintainer', 'owner')

# Status aliases -- everything outside this module imports them from here so a
# typo cannot silently create an eleventh state.
QUEUED = ManualScanJob.STATUS_QUEUED
DISPATCHING = ManualScanJob.STATUS_DISPATCHING
RUNNING = ManualScanJob.STATUS_RUNNING
IMPORTING = ManualScanJob.STATUS_IMPORTING
SUCCEEDED = ManualScanJob.STATUS_SUCCEEDED
PARTIAL_SUCCESS = ManualScanJob.STATUS_PARTIAL_SUCCESS
FAILED = ManualScanJob.STATUS_FAILED
TIMED_OUT = ManualScanJob.STATUS_TIMED_OUT
CANCELLED = ManualScanJob.STATUS_CANCELLED
DEAD_LETTER = ManualScanJob.STATUS_DEAD_LETTER

ACTIVE_STATUSES = ManualScanJob.ACTIVE_STATUSES
TERMINAL_STATUSES = ManualScanJob.TERMINAL_STATUSES

#: The transition table. `failed` is a parked, resumable state: a budgeted retry
#: may dispatch it again, otherwise it becomes `dead_letter`. Terminal states
#: have no outgoing edges -- see `apply_transition`.
STATUS_TRANSITIONS = {
    QUEUED: frozenset({DISPATCHING, CANCELLED, FAILED, DEAD_LETTER}),
    DISPATCHING: frozenset({RUNNING, FAILED, TIMED_OUT, CANCELLED, DEAD_LETTER}),
    RUNNING: frozenset({IMPORTING, FAILED, TIMED_OUT, CANCELLED, DEAD_LETTER}),
    IMPORTING: frozenset({SUCCEEDED, PARTIAL_SUCCESS, FAILED, TIMED_OUT,
                          CANCELLED, DEAD_LETTER}),
    FAILED: frozenset({DISPATCHING, DEAD_LETTER, CANCELLED}),
    SUCCEEDED: frozenset(),
    PARTIAL_SUCCESS: frozenset(),
    TIMED_OUT: frozenset(),
    CANCELLED: frozenset(),
    DEAD_LETTER: frozenset(),
}

#: Statuses shown as "still working" on the status page.
IN_FLIGHT_STATUSES = (QUEUED, DISPATCHING, RUNNING, IMPORTING)

#: DAST-20-A/B: `manual_scan_job.kind` (migration 265). 'repository' is every job before part B; 'dast' scans a saved
#: web address (`target_url`, `target_host`) and has no ref, commit or scope.
JOB_KIND_REPOSITORY = 'repository'
JOB_KIND_DAST = 'dast'

#: Terminal statuses that also kill the job's callback credential.
#:
#: A *successful* job deliberately keeps its credential until the credential's
#: own expiry, because the receipt key is pointless without it: the case it
#: exists for is a runner whose response was lost, retrying a delivery that
#: already imported, and a revoked credential would answer that retry with 401
#: instead of the same import id. Nothing new can arrive on a finished job
#: anyway -- `authorize_delivery` refuses a terminal job unless the delivery is
#: a byte-identical replay of something that job already imported.
CREDENTIAL_REVOKING_STATUSES = frozenset({CANCELLED, TIMED_OUT, DEAD_LETTER})

#: Version of the runner<->server contract. Bumped when the callback payload or
#: the manifest contract changes in a way an older runner image would get wrong;
#: it is part of the job's config snapshot so a report can be traced to the
#: contract it was produced under.
#: RUNNER-01 part 1.3: `2` is the pull runner's job answer (`services/scan_job_plan.py`); the lease negotiates it
#: (`runner_lease_service.contract_range`: this number and the one before it). No manifest reads it.
RUNNER_CONTRACT_VERSION = '2'

#: RUNNER-01 (plan 5.2): who hands out scans, `MANUAL_SCAN_DISPATCH_MODE`. `direct`: this application creates the
#: Kubernetes Job (`scan_runner_service.dispatch_job`) and no runner is given a job. `runner`: registered runners pull
#: jobs (`runner_lease_service.request_job`) and the direct path sends nothing. One path at a time.
DISPATCH_MODE_DIRECT = 'direct'
DISPATCH_MODE_RUNNER = 'runner'
DISPATCH_MODES = (DISPATCH_MODE_DIRECT, DISPATCH_MODE_RUNNER)

#: Human labels for the UI. Kept next to the states themselves so adding a
#: state without a label is a one-file change.
#: Display labels (lazy: module level). Converted with str() where they go into a dict; the job's stored status is the
#: raw key (I18N-06).
STATUS_LABELS = {
    QUEUED: lazy_pgettext('manual scan status', 'Queued'),
    DISPATCHING: lazy_pgettext('manual scan status', 'Dispatching'),
    RUNNING: lazy_pgettext('manual scan status', 'Running'),
    IMPORTING: lazy_pgettext('manual scan status', 'Importing'),
    SUCCEEDED: lazy_pgettext('manual scan status', 'Succeeded'),
    PARTIAL_SUCCESS: lazy_pgettext('manual scan status', 'Partial success'),
    FAILED: lazy_pgettext('manual scan status', 'Failed'),
    TIMED_OUT: lazy_pgettext('manual scan status', 'Timed out'),
    CANCELLED: lazy_pgettext('manual scan status', 'Cancelled'),
    DEAD_LETTER: lazy_pgettext('manual scan status', 'Dead letter'),
}

#: Chip tone per status, using the design system's `chip` macro tones.
STATUS_TONES = {
    QUEUED: 'default',
    DISPATCHING: 'accent',
    RUNNING: 'accent',
    IMPORTING: 'accent',
    SUCCEEDED: 'ok',
    PARTIAL_SUCCESS: 'warn',
    FAILED: 'danger',
    TIMED_OUT: 'danger',
    CANCELLED: 'default',
    DEAD_LETTER: 'danger',
}


def _now():
    return datetime.now(timezone.utc)


def as_utc(value):
    """DB rows store naive datetimes; treat them as UTC when comparing."""
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


class ManualScanError(LocalizedError):
    """Base class for refusals this feature produces deliberately.

    `http_status` lets the routes answer with the right code without matching
    on message text. Raised with an `N_` msgid and its values (I18N-09):
    `str(exc)` stays English for the API and the stored error, pages show
    `exc.user_message()`.
    """

    http_status = 400


def stored_error(error, limit=None):
    """(English text, {msgid, params} or None) of an error a scan row stores (I18N-09 A2).

    A LocalizedError keeps its msgid and values so a page can show it in the viewer's language
    (utils/stored_text.i18n_text); a plain str (a Kubernetes condition, a parser's diagnostics) is stored as it
    is. A list of them is several whole sentences (a failed scan's diagnosis: what failed, what it means), joined
    with "; " as a schedule's run errors are, and kept as a list of {msgid, params} that `i18n_text` reads. `limit`
    cuts the English text only.
    """
    if error is None:
        return None, None
    if isinstance(error, (list, tuple)):
        parts = [stored_error(item) for item in error if item is not None]
        if not parts:
            return None, None
        text = '; '.join(part_text for part_text, _ in parts)
        if limit is not None:
            text = text[:limit]
        i18n = [part_i18n for _, part_i18n in parts]
        return text, (i18n if all(item is not None for item in i18n) else None)
    text = str(error)
    if limit is not None:
        text = text[:limit]
    return text, (error.i18n if isinstance(error, LocalizedError) else None)


def set_error(row, error, *, limit=None):
    """Store `error` on a task or report row: `error` in English, `error_i18n` beside it."""
    row.error, row.error_i18n = stored_error(error, limit=limit)


class ManualScanDisabled(ManualScanError):
    http_status = 403


class ManualScanConflict(ManualScanError):
    http_status = 409


def raise_credential_unreadable():
    """SEC-24: refuse a scan whose credential (a clone token, a registry login, a DAST login's secret) is stored but
    cannot be opened with this installation's settings encryption key. The sentence names no credential and carries
    no exception text; the row's name and the reason are in the log (`settings_service._note_unreadable`)."""
    raise ManualScanConflict(N_('A credential this scan needs is stored but cannot be read; the scan was not '
                                'started.'))


def scan_credential(settings, key):
    """SEC-24: a credential a scan's Secret carries (a package registry login), read through `settings._get` as text
    ('' when unset). A stored one that cannot be opened refuses the scan (`raise_credential_unreadable`): the job fails
    at dispatch, or the runner's job request is refused with the sentence, instead of going on without it."""
    try:
        return str(settings._get(key, '') or '')
    except SettingUnreadable:
        pass                        # raised outside the handler: the refusal carries no chained exception
    raise_credential_unreadable()


class ManualScanNotFound(ManualScanError):
    http_status = 404


class ScopeError(ManualScanError):
    http_status = 422


class ScmTargetError(ManualScanError):
    http_status = 422


class CallbackRejected(ManualScanError):
    http_status = 409


class CallbackUnauthorized(ManualScanError):
    http_status = 401


class CallbackBusy(ManualScanError):
    """RUNNER-01 F11: the delivery collided with another transaction on the same job (a deadlock or a serialization
    failure) every time it was tried within the request. Nothing of it was kept and its receipt was released, so the
    uploader's next retry is taken; 503 is an answer it retries on."""
    http_status = 503


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

#: Report kinds a scanner is expected to deliver. One entry per artifact the
#: runner uploads, and the callback only accepts a kind that appears here.
REPORT_KINDS_BY_SCANNER = {
    'Trivy': ('trivy_report',),
    'Semgrep': ('semgrep_report',),
    'OSV-Scanner': ('osv_report',),
    'Syft': ('sbom',),
    # Manual scan 07-2: the build sandbox's `resolve.json` travels as the Dependency-Check task's second report. The
    # scanner's own report stays first: `scanner_container` reads the first kind as the one the scanner writes.
    'Dependency-Check': ('depcheck_report', 'build_resolution'),
    'Trivy Image': ('trivy_image_report',),
    # SCANCFG-01 phase 3: a JSON array of findings (`[]` when clean), read by the `Gitleaks Scan` parser.
    'Gitleaks': ('gitleaks_report',),
    # MS-GRYPE-01: Grype's own JSON report (`grype dir:... --output json`), read by the `Anchore Grype` parser.
    'Grype': ('grype_report',),
    # DAST-20-B: ZAP's XML report (parser `ZAP Scan`), then two artifact-only kinds the uploader sends before it: the
    # HTML report (a download for maintainers) and the list of URLs ZAP visited (the hook's `zap-urls.txt`). The import
    # of the XML reads the stored list of the same attempt (`dast_scan_service.visited_urls_for`).
    'ZAP': ('zap_report', 'zap_html', 'zap_visited_urls'),
}
#: DAST-20-E: the fourth, artifact-only kind of a ZAP task in an API scan: the OpenAPI document the runner scanned, which
#: becomes a routing source after a completed import (`dast_api_spec.store_scanned_document`).
ZAP_API_SPEC_KIND = 'zap_api_spec'

#: SYFT-INV-01: the scanners whose job is an inventory of components, not a vulnerability scan. Their report is a
#: CycloneDX BOM with no `vulnerabilities` array; the parser stores its components and marks the import inventory only
#: (`unknown` + `inventory_only`). For these an inventory-only import is the expected result, so the task succeeds. The
#: same import from any other scanner (a Trivy run that produced only a BOM) is not the scan that was asked for and the
#: task fails. A constant, not a setting: which scanner inventories is a fact of the runner image.
INVENTORY_SCANNERS = ('Syft',)


def is_inventory_scanner(scanner):
    return scanner in INVENTORY_SCANNERS


#: Report kinds the callback stores as an artifact and never imports (manual scan 07-2): the build sandbox's account of
#: which modules it resolved. Its receipt does not move the task: the scanner's own report decides the task's outcome.
ARTIFACT_ONLY_REPORT_KINDS = ('build_resolution', 'zap_html', 'zap_visited_urls', 'zap_api_spec')

#: Scanner (what the runner image runs) -> import type (what the parser registry
#: and the `n_scan_tool` row are called). Two vocabularies, and the callback is
#: the only place they meet: the runner never chooses its own import type, and
#: the import pipeline never sees a name it does not know.
IMPORT_SCAN_TYPE_BY_SCANNER = {
    'Trivy': 'Trivy Scan',
    'Semgrep': 'Semgrep SARIF',
    'OSV-Scanner': 'OSV Scan',
    'Syft': 'CycloneDX SBOM',
    'Dependency-Check': 'Dependency Check Scan',
    'Trivy Image': 'Trivy Scan',
    'Gitleaks': 'Gitleaks Scan',
    'Grype': 'Anchore Grype',
    'ZAP': 'ZAP Scan',
}

#: Curated Semgrep Registry packs that a scan requester may combine.  This is
#: intentionally an allowlist: accepting an arbitrary API value here would let
#: a scan request make the runner fetch rules from an attacker-controlled URL.
#: Administrators may add organization-owned configs through
#: ``MANUAL_SCAN_SEMGREP_RULESET``; those values are appended to this catalog.
SEMGREP_RULESET_CATALOG = (
    {
        'value': 'p/default',
        'focus': lazy_gettext('General'),
        'description': lazy_gettext("Semgrep's recommended high-signal baseline."),
    },
    {
        'value': 'p/security-audit',
        'focus': lazy_gettext('Security'),
        'description': lazy_gettext('Broader security review; expect more findings that need triage.'),
    },
    {
        'value': 'p/owasp-top-ten',
        'focus': 'OWASP Top 10',
        'description': lazy_gettext('Web application risks mapped to the OWASP Top 10.'),
    },
    {
        'value': 'p/secrets',
        'focus': lazy_gettext('Secrets'),
        'description': lazy_gettext('Credentials, tokens and private keys committed to source.'),
    },
)

#: AIR-04: where the rules named by ``MANUAL_SCAN_SEMGREP_RULES_VOLUME`` are mounted, read-only, in the Semgrep
#: container. With the volume set this path is the only Semgrep config: none of the registry's rules are in our image
#: (their license forbids distributing them), so the installation brings its own.
SEMGREP_LOCAL_RULES_PATH = '/rules/semgrep'

#: AIR-08: the open-licensed (MIT) rules the scan-runner image carries, and the manifest describing them
#: (scan-runner/rules/bundled-rules.json, written by scan-runner/update-bundled-rules.py). The manifest's own `path`
#: is this path (tested); the image puts the files there.
SEMGREP_BUNDLED_RULES_PATH = '/opt/scan-runner/rules/bundled'
#: The release whose runner image first carries them (`COPY rules/bundled/` in scan-runner/Dockerfile). The
#: application offers the option from its own copy of the manifest and cannot read the image: an image built from an
#: older checkout fails such a scan with Semgrep's MISSING_CONFIG, exit code 7 (services/scan_diagnostics_service).
SEMGREP_BUNDLED_RULES_MIN_RELEASE = '0.8.0'
_BUNDLED_MANIFEST = Path(__file__).resolve().parent.parent / 'scan-runner' / 'rules' / 'bundled-rules.json'
#: Display names of the manifest's Semgrep languages; `generic` and `regex` are matching modes, not languages.
_LANGUAGE_NAMES = {'c': 'C', 'cpp': 'C++', 'go': 'Go', 'java': 'Java', 'php': 'PHP', 'yaml': 'YAML',
                   'python': 'Python', 'javascript': 'JavaScript', 'typescript': 'TypeScript', 'kotlin': 'Kotlin'}


@functools.lru_cache(maxsize=1)
def bundled_semgrep_rules():
    """The bundled rule set as the manifest describes it: {'version', 'rules', 'languages'}; None without one."""
    try:
        manifest = json.loads(_BUNDLED_MANIFEST.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        logger.warning('AIR-08: the bundled Semgrep rules manifest is missing or unreadable: %s', _BUNDLED_MANIFEST)
        return None
    languages = [_LANGUAGE_NAMES.get(name, name) for name in manifest.get('languages', ())
                 if name not in ('generic', 'regex')]
    return {'version': manifest.get('version', ''), 'rules': int(manifest.get('rules', 0)), 'languages': languages}


def is_local_rules_path(value) -> bool:
    """PROD-02-F2-4 (review F1): a Semgrep config that is an absolute path in the pod and nothing else: it starts with
    `/` (not `//`) and has no `..` segment. This is the one allow-list. Semgrep resolves a `--config` value over the network in more
    cases than the prefixes `p/`, `r/`, `s/`, `http://` and `https://` (`auto`, `r2c`, a URL scheme in any case, the
    Semgrep platform names `code`, `policy`, `secrets` and `supply-chain`), so a deny-list of spellings always has a
    hole; a value that is not provably a path in the pod counts as remote."""
    text = str(value)
    return text.startswith('/') and not text.startswith('//') and '..' not in text.split('/')


def is_registry_config(value) -> bool:
    """A Semgrep config that may be fetched from the network (a Registry pack, a URL, `auto`, a platform name): every
    value that is not an absolute path in the pod (`is_local_rules_path`). The three gates, Connected features,
    readiness and diagnostics all ask this one question."""
    return not is_local_rules_path(value)


#: A host name or an IP address, nothing else: no percent-encoding, no IDN (`semgrep。dev` is semgrep.dev to IDNA).
_PLAIN_HOST = re.compile(r'[a-z0-9.-]+|[0-9a-f:.]+')
_SEMGREP_HOST = 'semgrep.dev'


def is_own_rules_url(value) -> bool:
    """PROD-02-F2-4 (owner decision, rush review): an http(s) URL to a rules host that is not semgrep.dev or one of its
    subdomains: an organisation's own rules, which the Semgrep Rules License does not cover. Only a value that parses
    as such with a plain ASCII host counts; `//host/x`, `file:`, `ftp:`, a bare name, a pod path, a backslash or a
    space, and a host we cannot read are not own URLs (and so count as Semgrep-hosted, `is_semgrep_hosted_config`)."""
    text = str(value)
    if not text.isascii() or '\\' in text or any(char.isspace() or not char.isprintable() for char in text):
        return False
    scheme, sep, rest = text.partition(':')
    if not sep:
        return False
    try:
        parts = urlsplit(scheme.lower() + ':' + rest)
        host = (parts.hostname or '').rstrip('.')
    except ValueError:
        return False
    if parts.scheme not in ('http', 'https') or not host or not _PLAIN_HOST.fullmatch(host):
        return False
    return host != _SEMGREP_HOST and not host.endswith('.' + _SEMGREP_HOST)


def is_semgrep_hosted_config(value) -> bool:
    """PROD-02-F2-4: a Semgrep config under the Semgrep Rules License, fetched from semgrep.dev: a Registry pack
    (`p/`, `r/`, `s/`), `auto`, `r2c`, a platform name (`code`, `policy`, `secrets`, `supply-chain`, any case) or a
    semgrep.dev URL. The licence gates (the Registry switch, the intel feed's pack gate, the settings note, readiness
    and diagnostics) ask this; the network questions (`--metrics off`, local rules, Connected features) ask
    `is_registry_config`. Same reasoning as `is_local_rules_path`: a deny-list of hosted spellings has holes, so every
    network config that is not provably an own-host URL (`is_own_rules_url`) counts as hosted."""
    return is_registry_config(value) and not is_own_rules_url(value)


def semgrep_bundled_only(rulesets) -> bool:
    """Whether a Semgrep run used the bundled open rules and nothing else (AIR-08): the narrow case."""
    return list(rulesets or ()) == [SEMGREP_BUNDLED_RULES_PATH]


def bundled_rules_may_be_missing(settings) -> bool:
    """Whether the image that runs a scan can be older than the bundled rules. Not with a scan runner: scans run in
    the runner's own image, and the pull agent is newer (release 0.9.12) than the rules (0.8.0). In `direct` mode
    the configured image reports no release."""
    return getattr(settings, 'dispatch_mode', DISPATCH_MODE_DIRECT) != DISPATCH_MODE_RUNNER


def _bundled_option(selected, older_image_possible=True):
    info = bundled_semgrep_rules()
    if info is None:
        return None
    description = gettext('%(count)s rules from open-licensed sets, for %(languages)s. Far narrower than p/default: '
                          'a scan without findings is not a clean bill.',
                          count=info['rules'], languages=', '.join(info['languages']))
    if older_image_possible:
        # The rules live in the runner image, not in this application: an image built before AIR-08 shipped
        # (release 0.8.0) has no /opt/scan-runner/rules/bundled, and Semgrep exits 7 (production job 15).
        note = gettext('Needs a runner image from release %(release)s or later.',
                       release=SEMGREP_BUNDLED_RULES_MIN_RELEASE)
        description = f'{description} {note}'
    return {
        'value': SEMGREP_BUNDLED_RULES_PATH,
        'focus': gettext('Bundled open rules'),
        'description': description,
        'selected': selected,
    }


def parse_semgrep_rules_volume(value):
    """(kind, name) of a ``configmap/<name>`` or ``pvc/<name>`` value; None when empty. Refuses anything else."""
    text = str(value or '').strip()
    if not text:
        return None
    match = K8S_VOLUME_REF.fullmatch(text)
    if not match:
        raise ManualScanConflict(
            N_('MANUAL_SCAN_SEMGREP_RULES_VOLUME must be configmap/<name> or pvc/<name>, got %(value)s.'),
            value=repr(text))
    return match.group(1), match.group(2)


def parse_scanner_db_volume(value):
    """The claim name of a ``pvc/<name>`` value (AIR-06); None when empty. Anything else is refused: a ConfigMap
    cannot hold the Trivy database, and a scanner switched offline without its database can only fail."""
    text = str(value or '').strip()
    if not text:
        return None
    match = K8S_PVC_REF.fullmatch(text)
    if not match:
        raise ManualScanConflict(N_('MANUAL_SCAN_SCANNER_DB_VOLUME must be pvc/<name>, got %(value)s.'),
                                 value=repr(text))
    return match.group(1)


def refuse_registry_rules_when_local(values):
    """With local rules, anything but the mounted path and the bundled open rules (AIR-08) is refused by name: a
    registry pack or URL would either reach the network the installation closed, or fail and read as a clean scan."""
    others = [value for value in values if value not in (SEMGREP_LOCAL_RULES_PATH, SEMGREP_BUNDLED_RULES_PATH)]
    if others:
        # One whole sentence per reason (I18N-09): a translated reason is never spliced into another sentence.
        if any(is_registry_config(value) for value in others):
            raise ManualScanConflict(
                N_('Semgrep Registry packs and URLs are refused: this instance scans with local rules only '
                   '(%(path)s, from MANUAL_SCAN_SEMGREP_RULES_VOLUME). Refused: %(refused)s.'),
                path=SEMGREP_LOCAL_RULES_PATH, refused=', '.join(others))
        raise ManualScanConflict(
            N_('Other Semgrep configs are refused: this instance scans with local rules only '
               '(%(path)s, from MANUAL_SCAN_SEMGREP_RULES_VOLUME). Refused: %(refused)s.'),
            path=SEMGREP_LOCAL_RULES_PATH, refused=', '.join(others))


def registry_rules_enabled(settings) -> bool:
    """PROD-02-F2-4: whether an administrator turned the Semgrep Registry's packs on (MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED).
    A settings object that does not say reads as off: the strict side is the one that fetches nothing."""
    return bool(getattr(settings, 'semgrep_registry_enabled', False))


def refuse_registry_rules_when_off(settings, values):
    """PROD-02-F2-4 (user decision F24 a): with the Registry switch off, a Registry pack or URL is refused by name. No
    pack reaches a Job then: the Semgrep Rules License is the administrator's to accept, not the product default. A URL
    to the organisation's own rules host is not a pack (`is_own_rules_url`) and passes."""
    if registry_rules_enabled(settings):
        return
    refused = [value for value in values if is_semgrep_hosted_config(value)]
    if refused:
        raise ManualScanConflict(
            N_('Semgrep Registry packs and URLs are refused: Registry rules are off for this instance, and Semgrep '
               'runs the bundled open rules. An administrator can allow them with the Semgrep Registry rules setting '
               '(MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED), accepting the Semgrep Rules License. Refused: %(refused)s.'),
            refused=', '.join(refused))


def refuse_registry_rules(settings, values):
    """Both reasons a Registry pack is refused, the switch first: the feed's sentence only matters once it is on."""
    refuse_registry_rules_when_off(settings, values)
    refuse_registry_rules_in_feed_mode(settings, values)


def refuse_registry_rules_in_feed_mode(settings, values):
    """INT-09 K3: with the intel feed on and no administrator choice of a Registry pack, a Registry pack or URL is
    refused by name; the scan would fetch it from semgrep.dev, outside the feed. No-op while the feed is off, with
    local rules (`refuse_registry_rules_when_local` speaks then) and once an administrator chose a pack.

    Only Semgrep-hosted configs are refused (owner decision, rush review): a URL to the organisation's own rules host
    is outside the Semgrep Rules License, so it passes with the feed on in every switch state, as before PROD-02-F2-4.
    A settings object that does not say whether the feed is on reads as off here; `semgrep_registry_allowed` is False
    whenever the Registry switch is off, so without the feed check this gate would also speak with the feed off."""
    if getattr(settings, 'semgrep_registry_allowed', True) or not getattr(settings, 'feed_mode', False):
        return
    refused = [value for value in values if is_semgrep_hosted_config(value)]
    if refused:
        raise ManualScanConflict(
            N_('Semgrep Registry packs and URLs are refused while the intel feed is on: the Semgrep Rules License does '
               'not let the feed carry them. An administrator can allow them by writing a pack in '
               'MANUAL_SCAN_SEMGREP_RULESET. Refused: %(refused)s.'),
            refused=', '.join(refused))


#: INT-09 K7 (user decision 2026-10-10): public Maven Central and the Gradle plugin portal. A registry profile on one of
#: these hosts (or below them) is not the installation's own registry: a build resolving through it would leave the feed.
PUBLIC_BUILD_REGISTRY_DOMAINS = (
    'maven.org', 'maven.apache.org', 'central.sonatype.com', 'gradle.org',
    # Review F3: the other well-known public Maven repositories, and the two Central/Gradle hosts by name.
    'repo1.maven.org', 'repo.maven.apache.org', 'plugins.gradle.org',
    'maven.google.com', 'dl.google.com', 'jitpack.io', 'repo.spring.io', 'repo.jenkins-ci.org',
    'oss.sonatype.org', 's01.oss.sonatype.org',
)


def is_public_build_registry(url) -> bool:
    """Whether a registry address is a well-known public Maven repository (Central, the Gradle plugin portal, Google,
    JitPack, Spring, Jenkins, Sonatype OSS), or has no host at all. Domains match case-insensitively, a trailing dot
    is ignored and subdomains are covered."""
    from urllib.parse import urlparse
    try:
        host = (urlparse(str(url or '').strip()).hostname or '').lower().rstrip('.')
    except ValueError:
        return True
    return not host or any(host == domain or host.endswith('.' + domain) for domain in PUBLIC_BUILD_REGISTRY_DOMAINS)


#: The profile fields the build sandbox is configured from (manual scan 07-2, plan section 3), frozen in the job's
#: `build_registry`. The credential is not among them: only the NAME of the setting that holds it. `id` is the profile's
#: database id: the pod's network label comes from it (`k8s_scan_job_service.registry_label`), never from the name.
BUILD_REGISTRY_FIELDS = ('id', 'name', 'base_url', 'auth_type', 'auth_header', 'username', 'secret_setting_key',
                         'verify_tls')
#: What the build sandbox knows how to pass to Maven and Gradle (`NativePackageRegistry.auth_type`).
BUILD_REGISTRY_AUTH_TYPES = ('none', 'basic', 'bearer', 'header')


def own_build_registry():
    """INT-09 K7 / manual scan 07-2: the installation's own Maven registry profile (Package Registries) a build resolves
    its dependencies through: the first enabled `maven` profile, by id, that is not on public Maven Central, as a dict
    of `BUILD_REGISTRY_FIELDS`. None when there is none, outside an application context, or when it cannot be read (then
    build-required SCA is refused in feed mode, never sent to Central). Read in a savepoint, so a failed read leaves the
    caller's transaction usable. The credential's value is never read here."""
    from flask import has_app_context
    if not has_app_context():
        return None
    from sqlalchemy.exc import SQLAlchemyError
    from models.native import NativePackageRegistry
    try:
        with db.session.begin_nested():
            rows = (db.session.query(*[getattr(NativePackageRegistry, name) for name in BUILD_REGISTRY_FIELDS])
                    .filter(NativePackageRegistry.ecosystem == 'maven', NativePackageRegistry.enabled.is_(True))
                    .order_by(NativePackageRegistry.id).all())
    except SQLAlchemyError:
        logger.warning('Manual scan: the package registry profiles could not be read; build-required SCA reads as '
                       'having no registry of its own.', exc_info=True)
        return None
    for row in rows:
        profile = dict(zip(BUILD_REGISTRY_FIELDS, row))
        if not is_public_build_registry(profile['base_url']):
            profile['verify_tls'] = bool(profile['verify_tls'])
            return profile
    return None


def own_build_registry_profile() -> str:
    """INT-09 K7: the name of the installation's own Maven registry profile (`own_build_registry`); '' when there is
    none, outside an application context, or when it cannot be read (then build-required SCA is refused in feed mode,
    never sent to Central)."""
    return (own_build_registry() or {}).get('name') or ''


def live_build_registry(name):
    """Manual scan 07-2: the enabled `maven` registry profile called `name` as it is now (`BUILD_REGISTRY_FIELDS`), or
    None when it was deleted, disabled or cannot be read. The dispatcher reads it to refuse a Job whose frozen profile
    is gone; it builds the Job from the frozen values, never from these."""
    from flask import has_app_context
    if not name or not has_app_context():
        return None
    from sqlalchemy.exc import SQLAlchemyError
    from models.native import NativePackageRegistry
    try:
        with db.session.begin_nested():
            row = (db.session.query(*[getattr(NativePackageRegistry, field) for field in BUILD_REGISTRY_FIELDS])
                   .filter(NativePackageRegistry.name == str(name), NativePackageRegistry.ecosystem == 'maven',
                           NativePackageRegistry.enabled.is_(True))
                   .first())
    except SQLAlchemyError:
        logger.warning('Manual scan: the build registry profile could not be read.', exc_info=True)
        return None
    return dict(zip(BUILD_REGISTRY_FIELDS, row)) if row is not None else None


def build_registry_refusal(profile):
    """Manual scan 07-2 (S4 = 1): why the build sandbox may not use this registry profile, as a ManualScanConflict, or
    None when it may (or when there is no profile). A credential is never sent over a connection without TLS
    verification, so a profile whose address is not https, or that switches verification off, is refused; so is an
    authentication type the sandbox does not know, a custom header without its name, and a credential without the name
    of the setting that holds it."""
    if not profile:
        return None
    from urllib.parse import urlparse
    name = str(profile.get('name') or '')
    try:
        parsed = urlparse(str(profile.get('base_url') or '').strip())
        # The address is a plain argument of the sandbox container: nothing that could carry a credential.
        plain = bool(parsed.hostname) and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
        scheme = parsed.scheme.lower()
    except ValueError:
        plain, scheme = False, ''
    if scheme != 'https' or not plain or profile.get('verify_tls') is not True:
        return ManualScanConflict(
            N_('The Maven registry profile %(name)s cannot be used by the build sandbox: its address must be https '
               'with TLS verification on. Change the profile under Package Registries.'), name=name)
    auth_type = str(profile.get('auth_type') or 'none')
    if (auth_type not in BUILD_REGISTRY_AUTH_TYPES
            or (auth_type == 'header' and not str(profile.get('auth_header') or '').strip())
            or (auth_type != 'none' and not str(profile.get('secret_setting_key') or '').strip())):
        return ManualScanConflict(
            N_('The Maven registry profile %(name)s cannot be used by the build sandbox: its authentication is not '
               'complete. Check it under Package Registries.'), name=name)
    return None


# ---------------------------------------------------------------------------
# MS-07N: NuGet feeds the build sandbox restores .NET projects through (internal plan MS-07N,
# section 3; owner decisions K3 a, K4 a, K6 a)
# ---------------------------------------------------------------------------
NUGET_ECOSYSTEM = 'nuget'
#: nuget.org's hosts. A source on one of them needs no profile while nuget.org is public for the scan (intel feed off,
#: `--nuget-public`); a `nuget` profile on one of them is not the installation's own feed and is never frozen.
NUGET_PUBLIC_HOSTS = ('api.nuget.org', 'www.nuget.org', 'nuget.org')
#: The profile fields the sandbox's NuGet overlay is configured from, frozen in the job's `build_nuget_registries`. The
#: credential is not among them: only the NAME of the setting that holds it. `id` is the profile's database id: the
#: overlay's source name, the Secret's key names and the pod's network label come from it, never from the name.
BUILD_NUGET_FIELDS = ('id', 'name', 'base_url', 'auth_type', 'username', 'secret_setting_key', 'verify_tls')
#: What NuGet's own client sends to a feed without a credential plugin: a user name and a password (an Azure Artifacts
#: PAT, a GitHub, Nexus or Artifactory token). It cannot send a bearer token or a custom header, and a NuGet API key is a
#: push credential, so the sandbox takes `none` and `basic` only.
BUILD_NUGET_AUTH_TYPES = ('none', 'basic')
#: How much of a repository's root NuGet.Config the run form reads for its feed check (plan section 6).
NUGET_CONFIG_MAX_BYTES = 256 * 1024
#: How many feed chips the run form shows at most.
NUGET_PREFLIGHT_MAX_SOURCES = 20
#: The sentence of a scan refused because the intel feed is on and the installation has no NuGet feed profile (K4 a).
NUGET_FEED_PROFILE_MISSING = N_(
    '.NET projects are not restored while the intel feed is on and no NuGet registry profile of your own is enabled: '
    'the build sandbox would reach nuget.org. Add your NuGet feed under Package Registries.')


def _default_port(scheme):
    return 443 if scheme == 'https' else 80


def nuget_feed_key(url):
    """`(host, path)` a NuGet source and a `nuget` profile are matched by (plan section 2 V8, "host (+ yol öneki)"), or
    None for anything that is not an absolute http(s) address.

    The host is lower case without a trailing dot, with its port only when it is not the scheme's default. The path is
    lower case, without a trailing `/` or a trailing `/index.json` (a V3 service index and the feed it belongs to name the
    same feed). The sandbox matches the repository's sources by the same rule (07N-1); the overlay then writes the
    PROFILE's address, so a match decides which profile replaces a source, never where a credential is sent."""
    from urllib.parse import unquote
    try:
        parsed = urlsplit(str(url or '').strip())
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or '').lower().rstrip('.')
        port = parsed.port
    except ValueError:
        return None
    if scheme not in ('http', 'https') or not host:
        return None
    if port and port != _default_port(scheme):
        host = f'{host}:{port}'
    path = unquote(parsed.path or '').rstrip('/')
    if path.lower().endswith('/index.json'):
        path = path[:-len('/index.json')]
    return host, path.rstrip('/').lower()


def is_public_nuget_host(host) -> bool:
    """Whether `host` (as `nuget_feed_key` names it) is one of nuget.org's (NUGET_PUBLIC_HOSTS)."""
    return str(host or '').lower() in NUGET_PUBLIC_HOSTS


def nuget_profile_for_source(url, profiles):
    """The profile (a dict with `base_url`) whose feed covers the NuGet source `url`: the same host and a path that is
    the profile's path or below it, the longest path winning, the lower id breaking a tie. None when none does."""
    source = nuget_feed_key(url)
    if source is None:
        return None
    best = None
    for profile in profiles or ():
        key = nuget_feed_key(profile.get('base_url'))
        if key is None or key[0] != source[0]:
            continue
        if key[1] and source[1] != key[1] and not source[1].startswith(key[1] + '/'):
            continue
        if best is None or len(key[1]) > len(nuget_feed_key(best.get('base_url'))[1]):
            best = profile
    return best


def nuget_registry_refusal(profile):
    """MS-07N (S4 = 1, K3 a): why the build sandbox may not restore through this `nuget` profile, as a ManualScanConflict,
    or None when it may. The address is a plain https address with TLS verification on (no login, query or fragment: it
    is a plain argument of the sandbox container), the authentication is none or basic, basic has a user name and the
    name of the setting holding the password, and the profile has its database id (labels and key names come from it)."""
    if not profile:
        return None
    name = str(profile.get('name') or '')
    try:
        parsed = urlsplit(str(profile.get('base_url') or '').strip())
        plain = bool(parsed.hostname) and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
        scheme = parsed.scheme.lower()
        parsed.port    # raises ValueError for a port that is not a number in range
    except ValueError:
        plain, scheme = False, ''
    if scheme != 'https' or not plain or profile.get('verify_tls') is not True:
        return ManualScanConflict(
            N_('The NuGet registry profile %(name)s cannot be used by the build sandbox: its address must be https '
               'with TLS verification on. Change the profile under Package Registries.'), name=name)
    profile_id = profile.get('id')
    auth_type = str(profile.get('auth_type') or 'none')
    if (auth_type not in BUILD_NUGET_AUTH_TYPES
            or isinstance(profile_id, bool) or not isinstance(profile_id, int) or profile_id < 1
            or (auth_type == 'basic' and not (str(profile.get('username') or '').strip()
                                              and str(profile.get('secret_setting_key') or '').strip()))):
        return ManualScanConflict(
            N_('The NuGet registry profile %(name)s cannot be used by the build sandbox: NuGet restores with no '
               'authentication or with a user name and a password or token (basic), complete. Check it under '
               'Package Registries.'), name=name)
    return None


def _nuget_registry_rows(*extra_filters):
    """The enabled `nuget` profiles (all, or by `extra_filters`) as dicts of BUILD_NUGET_FIELDS, by id. Read in a
    savepoint, so a failed read leaves the caller's transaction usable; [] outside an application context or when the
    table cannot be read. The credential's value is never read here."""
    from flask import has_app_context
    if not has_app_context():
        return []
    from sqlalchemy.exc import SQLAlchemyError
    from models.native import NativePackageRegistry
    try:
        with db.session.begin_nested():
            rows = (db.session.query(*[getattr(NativePackageRegistry, field) for field in BUILD_NUGET_FIELDS])
                    .filter(NativePackageRegistry.ecosystem == NUGET_ECOSYSTEM,
                            NativePackageRegistry.enabled.is_(True), *extra_filters)
                    .order_by(NativePackageRegistry.id).all())
    except SQLAlchemyError:
        logger.warning('Manual scan: the NuGet registry profiles could not be read.', exc_info=True)
        return []
    profiles = [dict(zip(BUILD_NUGET_FIELDS, row)) for row in rows]
    for profile in profiles:
        profile['verify_tls'] = bool(profile['verify_tls'])
    return profiles


def own_nuget_registries():
    """MS-07N (K3 a): the installation's own NuGet feed profiles: every enabled `nuget` profile, by id, that is not on
    nuget.org. Profiles the sandbox may not use (`nuget_registry_refusal`) are included: the caller decides."""
    return [profile for profile in _nuget_registry_rows()
            if not is_public_nuget_host((nuget_feed_key(profile['base_url']) or ('',))[0])]


def live_nuget_registry(profile_id):
    """MS-07N: the enabled `nuget` profile with this id as it is now, or None when it was deleted, disabled or cannot be
    read. The dispatcher reads it to refuse a Job whose frozen profile is gone or changed."""
    if isinstance(profile_id, bool) or not isinstance(profile_id, int):
        return None
    from models.native import NativePackageRegistry
    found = _nuget_registry_rows(NativePackageRegistry.id == profile_id)
    return found[0] if found else None


def live_registry_ca_pems(profile_ids):
    """REG-CA-01 part 2: `(id, name, ca_bundle_pem)` of the enabled registry profiles among `profile_ids` that have a CA, by
    id, as they are now. The dispatcher reads it per attempt (a rotated CA reaches a queued scan; the snapshot never holds
    the text). Read in a savepoint, so a failed read leaves the caller's transaction usable; a profile that is gone,
    disabled or has no CA is not in the result. `ManualScanConflict` (a fixed sentence) when the table cannot be read:
    dispatching without the CA would only fail later in a TLS error."""
    ids = sorted({pid for pid in profile_ids or () if isinstance(pid, int) and not isinstance(pid, bool)})
    if not ids:
        return []
    from sqlalchemy.exc import SQLAlchemyError
    from models.native import NativePackageRegistry
    try:
        with db.session.begin_nested():
            rows = (db.session.query(NativePackageRegistry.id, NativePackageRegistry.name,
                                     NativePackageRegistry.ca_bundle_pem)
                    .filter(NativePackageRegistry.id.in_(ids), NativePackageRegistry.enabled.is_(True),
                            NativePackageRegistry.ca_bundle_pem.isnot(None))
                    .order_by(NativePackageRegistry.id).all())
    except SQLAlchemyError:
        logger.warning('Manual scan: the CA of the registry profiles could not be read.', exc_info=True)
        raise ManualScanConflict(N_('The CA certificates of the registry profiles could not be read; queue the scan '
                                    'again.'))
    return [(row[0], row[1], row[2]) for row in rows if str(row[2] or '').strip()]


def nuget_feed_snapshot(settings):
    """What a scan whose .NET projects the build sandbox restores freezes about its NuGet feeds (K4 a):

    * intel feed off: every usable profile of the installation's own (`build_nuget_registries`, BUILD_NUGET_FIELDS, no
      credential) and nuget.org public (`build_nuget_public: True`); a source no profile covers is refused by the
      sandbox (K6 a). An unusable profile is left out: the sandbox then names its host as a feed with no profile.
    * intel feed on: the installation's first NuGet profile by id, alone, and nuget.org not public: the sandbox replaces
      every source with it (`--nuget-mirror`). With none the list is empty, and `assert_nuget_sandbox_allowed` refuses.
    """
    profiles = list(getattr(settings, 'nuget_registries', None) or [])
    if getattr(settings, 'feed_mode', False):
        first = profiles[:1]
        return {'build_nuget_registries': [{field: p.get(field) for field in BUILD_NUGET_FIELDS} for p in first],
                'build_nuget_public': False}
    usable = [p for p in profiles if nuget_registry_refusal(p) is None]
    return {'build_nuget_registries': [{field: p.get(field) for field in BUILD_NUGET_FIELDS} for p in usable],
            'build_nuget_public': True}


def assert_nuget_sandbox_allowed(settings, snapshot):
    """MS-07N: what a scan whose .NET projects the build sandbox restores needs, refused with a sentence otherwise. Only
    for a snapshot that froze `build_nuget_registries` (Trivy selected, Build SCA on, a .NET project in the scope).

    * The sandbox image, MANUAL_SCAN_BUILD_IMAGE, pinned by digest.
    * With the intel feed on, exactly one profile of the installation's own (K4 a), usable by the sandbox.
    * Every frozen profile usable by the sandbox (`nuget_registry_refusal`)."""
    snapshot = snapshot or {}
    if 'build_nuget_registries' not in snapshot:
        return
    image = snapshot['build_image'] if 'build_image' in snapshot else getattr(settings, 'build_image', '')
    if not build_image_pinned(image):
        raise ManualScanConflict(
            N_('Build-required SCA needs its build sandbox image: set MANUAL_SCAN_BUILD_IMAGE to an immutable '
               'reference (<image>@sha256:...).'))
    profiles = list(snapshot.get('build_nuget_registries') or [])
    feed = snapshot['feed_mode'] if 'feed_mode' in snapshot else getattr(settings, 'feed_mode', False)
    if feed and (len(profiles) != 1 or snapshot.get('build_nuget_public')):
        raise ManualScanConflict(NUGET_FEED_PROFILE_MISSING)
    for profile in profiles:
        refusal = nuget_registry_refusal(profile)
        if refusal is not None:
            raise refusal


def job_report_kinds(scanner, config_snapshot, settings=None):
    """The report kinds a task of `scanner` is expected to deliver in a job with `config_snapshot` (fixed at enqueue).

    MS-07N: a Trivy task whose job restores .NET projects in the build sandbox (the snapshot froze
    `build_nuget_registries`) also delivers the sandbox's `build_resolution`, after its own report kind (the scanner's
    report stays first: `scanner_container` reads the first kind as the one the scanner writes). Every other task's kinds
    are `REPORT_KINDS_BY_SCANNER`'s, so its uploader arguments are what they were."""
    kinds = tuple(settings.report_kinds_for(scanner) if settings is not None
                  else REPORT_KINDS_BY_SCANNER.get(scanner, ()))
    if scanner == 'Trivy' and 'build_nuget_registries' in (config_snapshot or {}) and \
            'build_resolution' not in kinds:
        kinds = kinds + ('build_resolution',)
    if scanner == 'ZAP' and (config_snapshot or {}).get('zap_api_source') in ('url', 'repository') and \
            ZAP_API_SPEC_KIND not in kinds:
        # DAST-20-E: an API scan also delivers the document it scanned (artifact-only, sent before the report).
        kinds = kinds + (ZAP_API_SPEC_KIND,)
    return kinds


def _xml_local_name(tag) -> str:
    return str(tag or '').rsplit('}', 1)[-1].lower()


def nuget_config_sources(text):
    """The enabled package sources of a NuGet.Config document, as `[(key, value)]` in order, or None when the document
    cannot be read (not XML, a DTD or an entity, over NUGET_CONFIG_MAX_BYTES, not a `configuration`).

    `<clear/>` drops the sources before it, `<remove key=…/>` drops one, and `disabledPackageSources` entries with the
    value `true` are left out, as NuGet reads a single file. Repository text: the caller shows a host, autoescaped, and
    never requests anything from it."""
    if text is None:
        return None
    if isinstance(text, (bytes, bytearray)):
        if len(text) > NUGET_CONFIG_MAX_BYTES:
            return None
        text = bytes(text).decode('utf-8', errors='replace')
    text = str(text)
    if len(text.encode('utf-8', errors='replace')) > NUGET_CONFIG_MAX_BYTES:
        return None
    try:
        from defusedxml import ElementTree as safe_et
        from defusedxml.common import DefusedXmlException
        root = safe_et.fromstring(text.lstrip('﻿'), forbid_dtd=True)
    except (DefusedXmlException, ValueError, SyntaxError):
        return None
    except Exception:     # defusedxml's ParseError and anything else the parser raises: an unreadable document
        return None
    if _xml_local_name(root.tag) != 'configuration':
        return None
    sources = []
    disabled = set()
    for section in root:
        name = _xml_local_name(section.tag)
        if name == 'packagesources':
            for item in section:
                kind = _xml_local_name(item.tag)
                key = str(item.get('key') or '').strip()
                if kind == 'clear':
                    sources = []
                elif kind == 'remove' and key:
                    sources = [s for s in sources if s[0].lower() != key.lower()]
                elif kind == 'add' and key:
                    sources = [s for s in sources if s[0].lower() != key.lower()]
                    sources.append((key, str(item.get('value') or '').strip()))
        elif name == 'disabledpackagesources':
            for item in section:
                if _xml_local_name(item.tag) == 'add' and str(item.get('value') or '').strip().lower() == 'true':
                    disabled.add(str(item.get('key') or '').strip().lower())
    return [(key, value) for key, value in sources if key.lower() not in disabled]


def nuget_feed_preflight(text, profiles, *, public=True):
    """The run form's feed check (plan section 6): one entry per host the repository's root NuGet.Config restores from,
    `{'host', 'status', 'profile'}`, in the order the file names them, at most NUGET_PREFLIGHT_MAX_SOURCES; None when the
    file cannot be read (then the form shows no chip and the sandbox decides, section 3.3).

    `status` is `profile` (a usable profile covers it; `profile` names it), `public` (nuget.org while it is public for the
    scan), `mirror` (intel feed on: the one profile replaces every source, K4 a) or `unknown` (no usable profile: the
    sandbox refuses it, K6 a). A source that is not an http(s) address (a folder in the repository) is not a feed and is
    left out. `profiles` are the frozen-to-be profiles (`nuget_feed_snapshot`); nothing is requested from any host."""
    sources = nuget_config_sources(text)
    if sources is None:
        return None
    profiles = list(profiles or ())
    mirror = profiles[0] if (not public and len(profiles) == 1) else None
    entries, seen = [], set()
    for _key, value in sources:
        key = nuget_feed_key(value)
        if key is None:
            continue
        host = key[0]
        if mirror is not None:
            status, profile = 'mirror', str(mirror.get('name') or '')
        elif public and is_public_nuget_host(host):
            status, profile = 'public', ''
        else:
            match = nuget_profile_for_source(value, profiles)
            status, profile = ('profile', str(match.get('name') or '')) if match else ('unknown', '')
        if (host, status, profile) in seen:
            continue
        seen.add((host, status, profile))
        entries.append({'host': host[:255], 'status': status, 'profile': profile[:120]})
        if len(entries) >= NUGET_PREFLIGHT_MAX_SOURCES:
            break
    return entries


# ---------------------------------------------------------------------------
# MS-07C: the credential Trivy Image logs in to a private image registry with (owner decision t58)
# ---------------------------------------------------------------------------
#: The registry profile fields an image scan is configured from. The credential is not among them: only the NAME of the
#: setting that holds it. `id` is the profile's database id (the pod's network label comes from it, never from the name).
IMAGE_REGISTRY_FIELDS = ('id', 'name', 'base_url', 'auth_type', 'username', 'secret_setting_key', 'verify_tls',
                         'enabled', 'bound_only')
#: MS-07C-SEL: the "No login" choice of a run (the form's and the API's `image_registry_id`, a definition's
#: `registry_login` option): the image is pulled without a credential even when its host has a profile.
IMAGE_REGISTRY_NO_LOGIN = 'none'
#: What a Docker-style `config.json` can carry for an image registry: basic (`auth`) and bearer (`registrytoken`).
IMAGE_REGISTRY_AUTH_TYPES = ('basic', 'bearer')
#: Docker Hub answers to three names; its `config.json` key is the legacy v1 address (Docker's DefaultAuthKey).
DOCKER_HUB_HOSTS = ('docker.io', 'index.docker.io', 'registry-1.docker.io')
DOCKER_HUB_CONFIG_KEY = 'https://index.docker.io/v1/'
#: `host[:port]`: a DNS name or an IPv4 address with an optional port. Nothing that could carry a login, a path, a
#: query or a scheme (SEC-04 / SEC-14 style: the host decides where a credential is sent).
_IMAGE_REGISTRY_HOST_RE = re.compile(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]{1,5})?')


def normalize_registry_host(host) -> str:
    """A registry host as profiles and image references are matched: lower case, no trailing dot, the three Docker Hub
    names as `docker.io`. '' for anything that is not a plain `host[:port]`."""
    text = str(host or '').strip().lower()
    if text.endswith('.'):
        text = text[:-1]
    if not text or not _IMAGE_REGISTRY_HOST_RE.fullmatch(text):
        return ''
    return 'docker.io' if text in DOCKER_HUB_HOSTS else text


def image_registry_host(image_ref) -> str:
    """The registry host of a container image reference, by Docker's reference rule: the first path component is the
    host when it holds a `.` or a `:` or is `localhost`; otherwise the image is on Docker Hub. The three Docker Hub
    names read as `docker.io`. '' when the host is not a plain `host[:port]` (the image reference then has no profile)."""
    name = str(image_ref or '').strip().split('@', 1)[0]
    if not name:
        return ''
    first, slash, _rest = name.partition('/')
    if not slash:
        return 'docker.io'
    if '.' in first or ':' in first or first.lower() == 'localhost':
        return normalize_registry_host(first)
    return 'docker.io'


def profile_registry_host(base_url) -> str:
    """The host an `oci` registry profile's address names, normalised as `image_registry_host` is. '' unless the address
    is exactly `https://host[:port]`: no login, path, query or fragment."""
    try:
        parsed = urlsplit(str(base_url or '').strip())
        plain = (parsed.scheme.lower() == 'https' and bool(parsed.hostname)
                 and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
                 and parsed.path in ('', '/'))
        netloc = parsed.netloc
        parsed.port    # raises ValueError for a port that is not a number in range
    except ValueError:
        return ''
    return normalize_registry_host(netloc) if plain else ''


def image_registry_config_key(host) -> str:
    """The key of a host in the `auths` map of the Docker `config.json` Trivy reads."""
    host = normalize_registry_host(host)
    return DOCKER_HUB_CONFIG_KEY if host == 'docker.io' else host


def image_registry_refusal(profile):
    """MS-07C: why Trivy Image may not use this registry profile, as a ManualScanConflict, or None when it may. A
    credential is never sent over a connection without TLS verification (S4, as for the build sandbox), so the address
    must be a plain `https://host[:port]` with verification on; the authentication is basic or bearer, with the name of
    the setting that holds the credential."""
    name = str((profile or {}).get('name') or '')
    ok = (bool(profile)
          and bool(profile_registry_host(profile.get('base_url')))
          and profile.get('verify_tls') is True
          and str(profile.get('auth_type') or '') in IMAGE_REGISTRY_AUTH_TYPES
          and bool(str(profile.get('secret_setting_key') or '').strip())
          and (profile.get('auth_type') != 'basic' or bool(str(profile.get('username') or '').strip())))
    if ok:
        return None
    return ManualScanConflict(
        N_('The image registry profile %(name)s cannot be used for image scans: its address must be https://<host> '
           'with TLS verification on, and it needs basic or bearer authentication with a credential. Check it under '
           'Package Registries.'), name=name)


def _image_registry_profiles(*extra_filters):
    """The enabled `oci` registry profiles (all, or by `extra_filters`) as dicts of IMAGE_REGISTRY_FIELDS, by id.
    Read in a savepoint, so a failed read leaves the caller's transaction usable; [] outside an application context or
    when the table cannot be read. The credential's value is never read here."""
    from flask import has_app_context
    if not has_app_context():
        return []
    from sqlalchemy.exc import SQLAlchemyError
    from models.native import NativePackageRegistry
    try:
        with db.session.begin_nested():
            rows = (db.session.query(*[getattr(NativePackageRegistry, field) for field in IMAGE_REGISTRY_FIELDS])
                    .filter(NativePackageRegistry.ecosystem == 'oci', NativePackageRegistry.enabled.is_(True),
                            *extra_filters)
                    .order_by(NativePackageRegistry.id).all())
    except SQLAlchemyError:
        logger.warning('Manual scan: the image registry profiles could not be read.', exc_info=True)
        return []
    profiles = [dict(zip(IMAGE_REGISTRY_FIELDS, row)) for row in rows]
    for profile in profiles:
        profile['verify_tls'] = bool(profile['verify_tls'])
    return profiles


def live_image_registry(name):
    """MS-07C: the enabled `oci` registry profile called `name` as it is now, or None when it was deleted, disabled or
    cannot be read. The dispatcher reads it to refuse a Job whose frozen profile is gone or changed."""
    if not name:
        return None
    from models.native import NativePackageRegistry
    found = _image_registry_profiles(NativePackageRegistry.name == str(name))
    return found[0] if found else None


def parse_image_registry_choice(raw):
    """MS-07C-SEL: a run's registry login choice as posted: None (no choice: the field was not sent), the string
    IMAGE_REGISTRY_NO_LOGIN, or a profile id (a positive whole number). `ValueError` for anything else (an empty value
    is refused, never read as "no choice": a CI variable that came out empty must not pick a login by itself)."""
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise ValueError('not a registry login choice')
    if isinstance(raw, int):
        if raw < 1:
            raise ValueError('not a registry login choice')
        return raw
    text = str(raw).strip()
    if text.lower() == IMAGE_REGISTRY_NO_LOGIN:
        return IMAGE_REGISTRY_NO_LOGIN
    if text.isdigit() and len(text) <= 10 and int(text) >= 1:
        return int(text)
    raise ValueError('not a registry login choice')


def _image_registry_bindings(profile_ids):
    """MS-07C-SEL: profile id -> (Product ids, Project ids) of its binding rows, for the ids given. Read in a savepoint;
    {} when there is nothing to read or the table cannot be read (every bound profile is then usable by no Project)."""
    ids = sorted({int(profile_id) for profile_id in profile_ids if profile_id})
    if not ids:
        return {}
    from sqlalchemy.exc import SQLAlchemyError
    from models.native import NativePackageRegistryBinding as Binding
    found = {}
    try:
        with db.session.begin_nested():
            rows = (db.session.query(Binding.registry_id, Binding.product_id, Binding.project_id)
                    .filter(Binding.registry_id.in_(ids)).all())
    except SQLAlchemyError:
        logger.warning('Manual scan: the image registry bindings could not be read.', exc_info=True)
        return {}
    for registry_id, product_id, project_id in rows:
        products, projects = found.setdefault(registry_id, (set(), set()))
        if product_id is not None:
            products.add(product_id)
        if project_id is not None:
            projects.add(project_id)
    return found


def project_product_id(project_id):
    """The Product (`n_product_type`) id of the Project `project_id`, or None (no Project, or one with no Product)."""
    if not project_id:
        return None
    from models.native import NativeProject
    row = db.session.query(NativeProject.prod_type_id).filter(NativeProject.id == project_id).first()
    return row[0] if row else None


def image_registry_usable_by(profile, bindings, *, project_id, product_id):
    """MS-07C-SEL: whether the Project `project_id` (of the Product `product_id`) may use the `oci` profile `profile`
    (a dict of IMAGE_REGISTRY_FIELDS). A profile that is not `bound_only` is open to every Project; a bound one only
    to the Projects it names and the Projects of the Products it names, so a bound profile whose rows are all gone is
    usable by none. `bindings` is `_image_registry_bindings`' answer."""
    if not profile:
        return False
    if not profile.get('bound_only'):
        return True
    products, projects = bindings.get(profile.get('id'), (set(), set()))
    return bool((project_id and project_id in projects) or (product_id and product_id in products))


def image_registry_options(host, *, project_id):
    """MS-07C-SEL: the enabled `oci` profiles on `host` (as `image_registry_host` names it), split for the Project
    `project_id`: (usable, others), each a list of IMAGE_REGISTRY_FIELDS dicts by id. ([], []) for no host."""
    wanted = normalize_registry_host(host)
    if not wanted:
        return [], []
    on_host = [profile for profile in _image_registry_profiles()
               if profile_registry_host(profile['base_url']) == wanted]
    if not on_host:
        return [], []
    bindings = _image_registry_bindings(profile['id'] for profile in on_host if profile.get('bound_only'))
    product_id = project_product_id(project_id)
    usable, others = [], []
    for profile in on_host:
        (usable if image_registry_usable_by(profile, bindings, project_id=project_id, product_id=product_id)
         else others).append(profile)
    return usable, others


def image_registry_profile_for(host, *, project_id=None):
    """MS-07C: the one enabled `oci` profile on `host` the Project `project_id` may use, or None. MS-07C-SEL: a host may
    have several; with more than one usable this answers None (the run has to choose: `image_registry_snapshot`).
    Without a Project only the profiles open to every Project count."""
    usable, _others = image_registry_options(host, project_id=project_id)
    return usable[0] if len(usable) == 1 else None


def image_registry_usable_now(profile, *, project_id):
    """MS-07C-SEL: whether the Project `project_id` may still use the `oci` profile `profile` (read now). The
    dispatcher asks this of the profile a scan froze."""
    if not profile:
        return False
    bindings = _image_registry_bindings([profile['id']]) if profile.get('bound_only') else {}
    return image_registry_usable_by(profile, bindings, project_id=project_id, product_id=project_product_id(project_id))


#: MS-07C review: the pod label that opens the network to a private registry is per pod, and the build sandbox (repository
#: build code) shares the pod with the image scan, so the two are never in one Job.
IMAGE_REGISTRY_WITH_BUILD_SANDBOX = N_(
    'This scan would run the build sandbox (build-required SCA, which runs repository code) in the same pod as the image '
    'scan of an image on %(host)s, a registry that has a credential. Run the image scan on its own.')
#: MS-07C-SEL: no choice was sent and the Project may use more than one login on the image's host.
IMAGE_REGISTRY_CHOICE_NEEDED = N_(
    'This Project may use several registry logins for %(host)s, so the scan has to say which: choose one under Registry '
    'login, or send image_registry_id (a registry profile id, or "none" for no login).')
#: MS-07C-SEL: the login chosen is not one this Project may use for an image on this host.
IMAGE_REGISTRY_CHOICE_REFUSED = N_(
    'The registry login chosen cannot be used for this scan: it must be an enabled container image registry profile '
    'for %(host)s that this Project may use. Choose another one, or "No login".')
#: MS-07C-SEL K3: the login a saved definition keeps no longer fits its run.
IMAGE_REGISTRY_DEFINITION_REFUSED = N_(
    'The registry login the scan definition %(name)s keeps cannot be used for an image on %(host)s by this Project: '
    'the profile was deleted, disabled, moved to another host or is not open to this Project. Choose another registry '
    'login in the definition.')
#: MS-07C-SEL: the posted choice is neither a profile id nor "none".
IMAGE_REGISTRY_CHOICE_INVALID = N_('The registry login must be a registry profile id or "none" for no login.')
#: MS-07C-SEL K3: a run of a definition that keeps a login named another one.
IMAGE_REGISTRY_DEFINITION_KEEPS_LOGIN = N_(
    'The scan definition %(name)s keeps its own registry login; run it without choosing another one.')
#: MS-07C-SEL: the dispatcher's refusal when the frozen profile is no longer open to the scan's Project.
IMAGE_REGISTRY_NOT_FOR_PROJECT = N_(
    'The image registry profile %(name)s this scan was queued with may no longer be used by this Project; choose '
    'another registry login and queue the scan again.')


def image_registry_snapshot(image_ref, scanners=(), *, project_id=None, choice=None, definition_name=None):
    """What a queued image scan freezes about its registry credential: `{}` when the run brings no login (no profile on
    the image's host this Project may use, or the choice "No login"; the job is then what it was, key for key), else
    the profile's name, id and the image's host. Never the credential, the user name or the name of the setting
    holding it.

    MS-07C-SEL: `choice` is the run's `image_registry_id` (`parse_image_registry_choice`). None (not sent: API v2/v3
    without the field, an older client): the only usable profile, as before, and a refusal when there are several. A
    profile id: it must be an enabled `oci` profile on the image's host that `project_id` may use, else a refusal (with
    `definition_name`, the sentence names the definition that keeps it). `ManualScanConflict` also when the profile may
    not be used for image scans at all, or the scan would run the build sandbox beside it."""
    if choice == IMAGE_REGISTRY_NO_LOGIN:
        return {}
    host = image_registry_host(image_ref)
    usable, _others = image_registry_options(host, project_id=project_id) if host else ([], [])
    if choice is None:
        if not usable:
            return {}
        if len(usable) > 1:
            raise ManualScanConflict(IMAGE_REGISTRY_CHOICE_NEEDED, host=host)
        profile = usable[0]
    else:
        profile = next((item for item in usable if item['id'] == choice), None)
        if profile is None:
            if definition_name:
                raise ManualScanConflict(IMAGE_REGISTRY_DEFINITION_REFUSED, name=definition_name, host=host or '-')
            raise ManualScanConflict(IMAGE_REGISTRY_CHOICE_REFUSED, host=host or '-')
    refusal = image_registry_refusal(profile)
    if refusal is not None:
        raise refusal
    if 'Dependency-Check' in list(scanners or ()):
        raise ManualScanConflict(IMAGE_REGISTRY_WITH_BUILD_SANDBOX, host=host)
    return {'image_registry_profile': profile['name'], 'image_registry_id': profile['id'],
            'image_registry_host': host}


def image_registry_hosts():
    """MS-07C: the hosts of the enabled, usable `oci` profiles, sorted (hosts only, never a name)."""
    return sorted({host for profile in _image_registry_profiles()
                   if image_registry_refusal(profile) is None
                   and (host := profile_registry_host(profile['base_url']))})


def _offered(profiles, *, project_id, product_id):
    bindings = _image_registry_bindings(profile['id'] for profile in profiles if profile.get('bound_only'))
    offered = [{'id': profile['id'], 'name': profile['name'], 'host': profile_registry_host(profile['base_url'])}
               for profile in profiles
               if image_registry_usable_by(profile, bindings, project_id=project_id, product_id=product_id)]
    offered.sort(key=lambda item: (item['host'], item['name'].lower(), item['id']))
    return offered


def image_registry_run_choices(project_id):
    """MS-07C-SEL: what the Run scan form offers a Project under "Registry login": `profiles`, the enabled `oci`
    profiles it may use that image scans can use (id, name, host; never the user name, the credential or the setting's
    name), by host then name; `blocked_hosts`, the hosts that have such a profile but none this Project may use (the
    form then says "This registry has a login, but not for this Project" for an image there). Hosts and names only."""
    profiles = [profile for profile in _image_registry_profiles() if image_registry_refusal(profile) is None]
    offered = _offered(profiles, project_id=project_id, product_id=project_product_id(project_id))
    hosts = {profile_registry_host(profile['base_url']) for profile in profiles}
    return {'profiles': offered, 'blocked_hosts': sorted(hosts - {item['host'] for item in offered})}


def image_registry_definition_choices(*, project_id=None, product_id=None):
    """MS-07C-SEL: the `oci` profiles a saved definition may keep as its registry login (id, name, host), by host then
    name: a Project's definition, those its Project may use; a Product's template, those open to every Project or bound
    to that Product (a template runs in every Project of the Product)."""
    profiles = [profile for profile in _image_registry_profiles() if image_registry_refusal(profile) is None]
    if project_id is not None:
        product_id = project_product_id(project_id)
    return _offered(profiles, project_id=project_id, product_id=product_id)


_PINNED_IMAGE = re.compile(r'[^\s@]+@sha256:[0-9a-fA-F]{64}')


def build_image_pinned(value) -> bool:
    """Whether a MANUAL_SCAN_BUILD_IMAGE value is one immutable reference (`<image>@sha256:<64 hex>`)."""
    return bool(_PINNED_IMAGE.fullmatch(str(value or '').strip()))


def assert_build_sandbox_allowed(settings, scanners, snapshot=None):
    """Manual scan 07-2: what a Dependency-Check scan needs from its build sandbox, refused with a sentence otherwise.
    Called when a scan is queued, with the snapshot being frozen (its values win over the live settings, as in the Job);
    the Job builder checks the frozen values again.

    * The sandbox image, MANUAL_SCAN_BUILD_IMAGE, pinned by digest.
    * The registry profile, when there is one, usable by the sandbox (`build_registry_refusal`). With none and the feed
      off, the build resolves from public Maven Central (S3 = 1); with none and the feed on, `assert_scanner_data_allowed`
      has refused already (K7).
    """
    # MS-07N: a scan whose .NET projects the sandbox restores (Trivy, Build SCA on, a .NET project in the scope).
    assert_nuget_sandbox_allowed(settings, snapshot)
    if 'Dependency-Check' not in list(scanners or ()):
        return
    snapshot = snapshot or {}
    image = snapshot['build_image'] if 'build_image' in snapshot else getattr(settings, 'build_image', '')
    if not build_image_pinned(image):
        raise ManualScanConflict(
            N_('Build-required SCA needs its build sandbox image: set MANUAL_SCAN_BUILD_IMAGE to an immutable '
               'reference (<image>@sha256:...).'))
    profile = snapshot['build_registry'] if 'build_registry' in snapshot else getattr(settings, 'build_registry', None)
    refusal = build_registry_refusal(profile)
    if refusal is not None:
        raise refusal


def assert_scanner_data_allowed(settings, scanners, snapshot=None):
    """INT-09 part 6: what the runner may read while the intel feed is on, refused with a sentence otherwise. Called
    when a scan is queued and again when its Job is built (the feed may have been switched on in between), with the
    job's frozen `snapshot`; its volumes and rule sets win over the live settings, as they do in the manifest.

    * OSV-Scanner needs the offline database volume (`MANUAL_SCAN_SCANNER_DB_VOLUME`): without it the scan would query
      osv.dev.
    * Dependency-Check (build-required SCA) needs the scanner database volume (INT-09 part 9, K1 = a2): it then reads
      only the database the updater builds there from the feed's files. Without the volume it would download its NVD
      data. It also needs the installation's own Maven registry profile, frozen at queue time (K7): without one the
      build would resolve its dependencies from public Maven Central.
    * Semgrep with a Registry pack needs the administrator's explicit choice (K3 = 1), and local rules refuse packs
      anyway.

    * Trivy Image is refused when its database would come only from an authenticated mirror (the feed's registry
      front, a feed login Secret and no offline volume): the image scan pulls images from any registry, so the feed
      login (INT-08 part 4: a mounted docker config) goes to the filesystem scan only and the image scan would have no
      credential.

    Trivy is not refused: it keeps reading ghcr.io until the Trivy front exists (K2 = 1), which the readiness row and
    Connected features say. With the feed off nothing here applies.
    """
    if not getattr(settings, 'feed_mode', False):
        return
    snapshot = snapshot or {}

    def frozen(key, fallback=''):
        return snapshot[key] if key in snapshot else getattr(settings, key, fallback)

    scanners = list(scanners or ())
    if 'Dependency-Check' in scanners:
        if not parse_scanner_db_volume(frozen('scanner_db_volume')):
            raise ManualScanConflict(
                N_('Dependency-Check is not started while the intel feed is on and no scanner database volume is set: '
                   'it would download its NVD data from the internet. Set MANUAL_SCAN_SCANNER_DB_VOLUME to the volume '
                   'the feed fills, where the Dependency-Check updater builds its database.'))
        # Absent from a snapshot that has `feed_mode`: none was frozen (queued with the feed off, or no profile), so it
        # reads as empty and never as the live profile. Only a snapshot without `feed_mode` (older) reads the live one.
        profile = '' if ('feed_mode' in snapshot and 'build_registry_profile' not in snapshot) \
            else frozen('build_registry_profile')
        if not str(profile or '').strip():
            raise ManualScanConflict(
                N_('Build-required SCA is not started while the intel feed is on and no Maven registry profile of '
                   'your own is enabled: the build would resolve its dependencies from public Maven Central. Add '
                   'your Maven repository under Package Registries.'))
    login = (snapshot['feed_credential_secret'] if 'feed_credential_secret' in snapshot
             else getattr(settings, 'trivy_feed_secret', ''))
    if ('Trivy Image' in scanners and str(login or '').strip()
            and str(frozen('trivy_db_repository') or '').strip()
            and not parse_scanner_db_volume(frozen('scanner_db_volume'))):
        raise ManualScanConflict(
            N_('Image scans are not started while the intel feed is on and the Trivy database comes only from an '
               'authenticated mirror: the feed login is never sent to the registry of the image being scanned. Set '
               'MANUAL_SCAN_SCANNER_DB_VOLUME to the volume the feed fills, or clear '
               'MANUAL_SCAN_FEED_CREDENTIAL_SECRET.'))
    if 'OSV-Scanner' in scanners and not parse_scanner_db_volume(frozen('scanner_db_volume')):
        raise ManualScanConflict(
            N_('OSV-Scanner is not started while the intel feed is on and no offline database volume is set: it would '
               'query osv.dev. Set MANUAL_SCAN_SCANNER_DB_VOLUME to the volume the feed fills.'))
    if 'Semgrep' in scanners and not frozen('semgrep_rules_volume') and not settings.semgrep_registry_allowed:
        # The configs the Job will really pass: `_semgrep_argv` reads the frozen string `semgrep_ruleset` and, with none,
        # the live setting's raw value ('p/default' while nobody chose), not `semgrep_rulesets`' feed-mode default.
        raw = snapshot['semgrep_ruleset'] if 'semgrep_ruleset' in snapshot and snapshot['semgrep_ruleset'] \
            else getattr(settings, 'semgrep_ruleset', SEMGREP_BUNDLED_RULES_PATH)
        rulesets = [part.strip() for part in re.split(r'[,\n]+', str(raw)) if part.strip()] \
            or [SEMGREP_BUNDLED_RULES_PATH]
        refuse_registry_rules_in_feed_mode(settings, rulesets)


#: MS-GRYPE-01: said when a scan selects Grype and the installation scans offline. Fixed text: the form, the readiness row
#: and the refusal all say the same thing.
GRYPE_OFFLINE_REFUSAL = N_(
    'Grype is not started: its vulnerability database is not available to an installation that scans offline yet '
    '(the intel feed is on, or a scanner database volume is set). Deselect Grype for these scans.')


def grype_needs_online_database(settings, snapshot=None):
    """MS-GRYPE-01, part 2: whether this installation scans offline, with the job's frozen values winning over the live
    settings (`feed_mode`, `scanner_db_volume`). Grype downloads its database from grype.anchore.io on every scan and has no
    offline database source yet (the shared volume comes in part 3), so with the feed on or a scanner database volume set
    a scan that selects it would either reach the internet or fail on an empty database: it is refused instead."""
    snapshot = snapshot or {}
    feed = snapshot['feed_mode'] if 'feed_mode' in snapshot else getattr(settings, 'feed_mode', False)
    volume = snapshot['scanner_db_volume'] if 'scanner_db_volume' in snapshot \
        else getattr(settings, 'scanner_db_volume', '')
    return bool(feed) or bool(str(volume or '').strip())


def assert_grype_database_available(settings, scanners, snapshot=None):
    """MS-GRYPE-01: a scan that selects Grype is refused with `GRYPE_OFFLINE_REFUSAL` while the installation scans
    offline (`grype_needs_online_database`). Called when a scan is queued and again when its Job is built, like
    `assert_scanner_data_allowed`."""
    if 'Grype' in list(scanners or ()) and grype_needs_online_database(settings, snapshot):
        raise ManualScanConflict(GRYPE_OFFLINE_REFUSAL)


def assert_semgrep_rules_allowed(settings, scanners, snapshot=None):
    """PROD-02-F2-4: with the Registry switch off, no Registry pack reaches a Semgrep Job, whatever the intel feed says.
    Called when a scan is queued and again when its Job is built, with the job's frozen `snapshot` (its rule sets win
    over the live settings, as in the manifest): a scan queued before the switch existed, or before it was turned off,
    is refused with a sentence and run again, never run on different rules than the ones it shows. Local rules
    (a mounted volume) refuse packs on their own (`refuse_registry_rules_when_local`)."""
    if 'Semgrep' not in list(scanners or ()) or registry_rules_enabled(settings):
        return
    snapshot = snapshot or {}
    volume = snapshot['semgrep_rules_volume'] if 'semgrep_rules_volume' in snapshot \
        else getattr(settings, 'semgrep_rules_volume', '')
    if volume:
        return
    raw = snapshot.get('semgrep_ruleset') or getattr(settings, 'semgrep_ruleset', '')
    refuse_registry_rules_when_off(settings, [part.strip() for part in re.split(r'[,\n]+', str(raw)) if part.strip()])


def import_scan_type(scanner: str) -> str:
    """The parser registry name for a runner scanner.

    Unknown scanners are refused rather than passed through: an import under a
    name the registry does not know would fail with "Unknown scan type", which
    reads like a parser bug rather than a missing adapter.
    """
    scan_type = IMPORT_SCAN_TYPE_BY_SCANNER.get(scanner)
    if not scan_type:
        raise ManualScanConflict(
            N_('Scanner %(scanner)r has no import type registered; its scanning profile has not been delivered.'), scanner=scanner)
    return scan_type



class ManualScanSettings:
    # SET-02: the defaults (and their bounds and page) are in services/setting_registry.py.
    """A read-once view of the manual scan settings for one operation."""

    def __init__(self, service=None):
        self._svc = service or SettingsService()

    def _get(self, key, default):
        """The setting as text, `default` when it is unset or empty.

        SEC-24: a secret (`setting_key_policy.is_secret_key`: a registry login, a clone token) is read with
        `get_secret`, and a stored one that cannot be opened raises `secret_seal.SecretUnreadable` instead of reading
        as `default`: the registry logins and the log masking that read through here must not go on without it. Every
        other failure of a read still answers `default` (settings must not break a scan)."""
        from services.secret_seal import SecretUnreadable
        from services.setting_key_policy import is_secret_key
        try:
            secret_read = getattr(self._svc, 'get_secret', None) if is_secret_key(key) else None
            value = secret_read(key, default) if secret_read is not None else self._svc.get(key, default)
        except SecretUnreadable:
            raise
        except Exception:  # pragma: no cover - settings must not break a scan
            logger.warning('Manual scan: could not read setting %s', key, exc_info=True)
            return default
        return default if value is None or value == '' else value

    def _get_bool(self, key, default=False):
        return parse_bool(self._get(key, None), default, key=key)

    def _get_int(self, key, default):
        try:
            return int(str(self._get(key, default)).strip())
        except (TypeError, ValueError):
            return default

    @property
    def enabled(self) -> bool:
        return self._get_bool('MANUAL_SCAN_ENABLED', False)

    @property
    def namespace(self) -> str:
        """The runner namespace, or '' when `MANUAL_SCAN_NAMESPACE` is not set (OSS-01 P4h).

        There is no default: an installation names the namespace that carries its runner manifests, and until it does
        nothing may create a Job or a Secret, or ask the Kubernetes API anything, with a guessed one. Every reader
        goes through this property; the pod's own namespace file never stands in for it (`K8sApiClient.namespace`).
        """
        return str(self._get('MANUAL_SCAN_NAMESPACE', '') or '').strip()

    @property
    def namespace_configured(self) -> bool:
        return bool(self.namespace)

    @property
    def max_concurrent_jobs(self) -> int:
        return max(1, self._get_int('MANUAL_SCAN_MAX_CONCURRENT_JOBS', default_of('MANUAL_SCAN_MAX_CONCURRENT_JOBS')))

    @property
    def queue_limit(self) -> int:
        return max(1, self._get_int('MANUAL_SCAN_QUEUE_LIMIT', default_of('MANUAL_SCAN_QUEUE_LIMIT')))

    @property
    def job_timeout_minutes(self) -> int:
        return max(1, self._get_int('MANUAL_SCAN_JOB_TIMEOUT_MINUTES', default_of('MANUAL_SCAN_JOB_TIMEOUT_MINUTES')))

    @property
    def callback_grace_minutes(self) -> int:
        return max(0, self._get_int('MANUAL_SCAN_CALLBACK_GRACE_MINUTES', default_of('MANUAL_SCAN_CALLBACK_GRACE_MINUTES')))

    @property
    def report_max_bytes(self) -> int:
        return max(0, self._get_int('MANUAL_SCAN_REPORT_MAX_BYTES', default_of('MANUAL_SCAN_REPORT_MAX_BYTES')))

    @property
    def retention_days(self) -> int:
        return max(1, self._get_int('MANUAL_SCAN_REPORT_RETENTION_DAYS', default_of('MANUAL_SCAN_REPORT_RETENTION_DAYS')))

    @property
    def max_attempts(self) -> int:
        return max(1, self._get_int('MANUAL_SCAN_MAX_ATTEMPTS', default_of('MANUAL_SCAN_MAX_ATTEMPTS')))

    @property
    def lease_seconds(self) -> int:
        return max(30, self._get_int('MANUAL_SCAN_LEASE_SECONDS', default_of('MANUAL_SCAN_LEASE_SECONDS')))

    @property
    def reconcile_interval_seconds(self) -> int:
        return max(30, self._get_int('MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS', default_of('MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS')))

    @property
    def dispatch_mode(self) -> str:
        """RUNNER-01: `direct` or `runner` (`MANUAL_SCAN_DISPATCH_MODE`). Anything else reads as `direct`, the default:
        the path an installation had before runners existed."""
        value = str(self._get('MANUAL_SCAN_DISPATCH_MODE', default_of('MANUAL_SCAN_DISPATCH_MODE')) or '')
        value = value.strip().lower()
        return value if value in DISPATCH_MODES else DISPATCH_MODE_DIRECT

    @property
    def service_tag(self) -> str:
        return str(self._get('MANUAL_SCAN_SERVICE_TAG', 'manual-scan')).strip() or 'manual-scan'

    @property
    def scanners(self):
        raw = self._get('MANUAL_SCAN_SCANNERS', 'Trivy')
        names = [part.strip() for part in str(raw).split(',') if part.strip()]
        return tuple(names) or ('Trivy',)

    def image_for(self, scanner: str) -> str:
        """The per-scanner catalog image an operator named (`MANUAL_SCAN_IMAGE__<SCANNER>`), or '' when none.

        There is no built-in default (it named tool versions years behind the runner's and never ran): every scanner
        runs from the one runner image (`k8s_scan_job_service.agent_image`), and a dispatch writes that image and
        digest into the task and the job snapshot (`scan_runner_service`), keeping this value as `catalog_image`."""
        return str(self._get(f'MANUAL_SCAN_IMAGE__{scanner.upper()}', '')).strip()

    def image_digest_for(self, scanner: str) -> str:
        return str(self._get(f'MANUAL_SCAN_IMAGE_DIGEST__{scanner.upper()}', '')).strip()

    @property
    def semgrep_registry_enabled(self) -> bool:
        """PROD-02-F2-4 (user decision F24 a): an administrator turned the Semgrep Registry's packs on. Seeded off:
        the default rules are the open-licensed ones the runner image carries."""
        return self._get_bool('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED', default_of('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED'))

    @property
    def semgrep_ruleset(self) -> str:
        """The rule sets a scan without a volume would use, joined: the same answer as `semgrep_rulesets` without the
        volume branch. The runner reads this string when a job froze none."""
        return ','.join(self._semgrep_configured_rulesets())

    @property
    def semgrep_rules_volume(self) -> str:
        return str(self._get('MANUAL_SCAN_SEMGREP_RULES_VOLUME', '') or '').strip()

    @property
    def feed_mode(self) -> bool:
        """INT-09: the intel feed is on (`intel_feed_client.feed_enabled`: the switch, the address and the key). The
        runner then takes its third-party data from the feed or from the installation's own volumes, never from a
        public address by default. Unreadable settings read as on: the strict side is the one that sends nothing out."""
        from services.intel_feed_client import feed_enabled
        try:
            # strict: the lenient read answers "off" on a database error, which would freeze a feed-mode Job as feed off
            return feed_enabled(self._svc, strict=True)
        except Exception:
            logger.warning('Manual scan: could not tell whether the intel feed is on; reading it as on.', exc_info=True)
            return True

    @property
    def feed_credential_secret(self) -> str:
        """INT-09 part 6, INT-08 part 4: the `kubernetes.io/dockerconfigjson` Secret (in the runner namespace) holding
        the registry login for the intel feed's front; what the setting says, whether or not Trivy uses it."""
        return str(self._get('MANUAL_SCAN_FEED_CREDENTIAL_SECRET', '') or '').strip()

    @property
    def trivy_db_on_front(self) -> bool:
        """INT-08 part 4: whether Trivy's database mirror (`MANUAL_SCAN_TRIVY_DB_REPOSITORY`) is on the intel feed's
        registry front, the host of the feed address. Never assumed (K9 a): only a mirror written there is."""
        from services import registry_front_service as front
        return front.on_front(self.trivy_db_repository, front.front_host(self._svc))

    @property
    def trivy_feed_secret(self) -> str:
        """The Secret whose login Trivy gets: `feed_credential_secret` while the intel feed is on and Trivy's mirror is
        the feed's registry front, else ''. The login goes to no other registry (plan section 7)."""
        if not self.feed_mode or not self.trivy_db_on_front:
            return ''
        return self.feed_credential_secret

    @property
    def trivy_timeout(self) -> str:
        """K10 a: Trivy's `--timeout` (MANUAL_SCAN_TRIVY_TIMEOUT, such as `15m`); '' keeps Trivy's own 5 minutes. A
        value the registry would not accept (an environment variable) reads as empty, with a warning in the log."""
        value = str(self._get('MANUAL_SCAN_TRIVY_TIMEOUT', '') or '').strip()
        if not value:
            return ''
        from services import setting_registry
        try:
            return setting_registry.parse(setting_registry.spec_for('MANUAL_SCAN_TRIVY_TIMEOUT'), value)
        except setting_registry.SettingValueError:
            logger.warning('Manual scan: MANUAL_SCAN_TRIVY_TIMEOUT %r is not a duration; Trivy keeps its default.',
                           value)
            return ''

    @property
    def semgrep_ruleset_explicit(self) -> str:
        """What an administrator (or the environment) wrote in MANUAL_SCAN_SEMGREP_RULESET; '' when nothing was.
        `semgrep_ruleset` answers `p/default` then, which is the code's choice and not theirs (INT-09 K3)."""
        return str(self._get('MANUAL_SCAN_SEMGREP_RULESET', '') or '').strip()

    @property
    def semgrep_registry_allowed(self) -> bool:
        """Whether Semgrep Registry packs may be chosen. Only once an administrator turned them on
        (`semgrep_registry_enabled`, PROD-02-F2-4). With the intel feed on as well (INT-09 K3 = 1) the Semgrep Rules
        License does not let the feed carry the packs, and a scan that fetches them from semgrep.dev leaves the feed,
        so that also takes an explicit choice, a registry pack written in the setting. A URL to the organisation's own
        rules host is not a pack (`is_own_rules_url`): writing one is no choice of the Registry."""
        if not self.semgrep_registry_enabled:
            return False
        if not self.feed_mode:
            return True
        return any(is_semgrep_hosted_config(part) for part in self._explicit_rulesets())

    @property
    def semgrep_registry_ignored(self):
        """The Registry packs and URLs written in MANUAL_SCAN_SEMGREP_RULESET that no scan uses because the Registry
        switch is off: what an installation that ran p/default before PROD-02-F2-4 still has in the setting. A URL to the
        organisation's own rules host is used with the switch off, so it is never listed here."""
        if self.semgrep_registry_enabled:
            return ()
        return tuple(part for part in self._explicit_rulesets() if is_semgrep_hosted_config(part))

    @property
    def semgrep_default_ruleset(self) -> str:
        """What an empty MANUAL_SCAN_SEMGREP_RULESET means right now: the bundled open rules, except that with the
        Registry switch on and the intel feed off it is p/default as before PROD-02-F2-4. The settings page shows it."""
        if self.semgrep_registry_enabled and not self.feed_mode:
            return 'p/default'
        return SEMGREP_BUNDLED_RULES_PATH

    def _explicit_rulesets(self):
        return tuple(dict.fromkeys(part.strip() for part in re.split(r'[,\n]+', self.semgrep_ruleset_explicit)
                                   if part.strip()))

    def _semgrep_configured_rulesets(self):
        """The configs from the setting alone (no volume). The bundled open rules are the default for every
        installation. A Registry pack counts only with the switch on: with it off the administrator's packs are
        left out and, with nothing else written, the bundled rules run (PROD-02-F2-4). With it on and nothing
        written the default is p/default as before, except under the intel feed (INT-09 K3 = 1), which keeps the
        bundled rules. A URL to the organisation's own rules host (`is_own_rules_url`) is not a pack: it stays with the
        switch off, with or without the intel feed, and the bundled rules are added only when nothing stays."""
        explicit = self._explicit_rulesets()
        if not self.semgrep_registry_enabled:
            return (tuple(part for part in explicit if not is_semgrep_hosted_config(part))
                    or (SEMGREP_BUNDLED_RULES_PATH,))
        if not explicit:
            return (self.semgrep_default_ruleset,)
        return explicit

    @property
    def semgrep_rulesets(self):
        """Ordered Semgrep configs from the backward-compatible setting.

        Semgrep accepts ``--config`` more than once.  Keeping the existing key
        avoids a migration while allowing a curated security ruleset and local
        organization rules to run together.  Commas and newlines are accepted
        because the settings screen is edited by people, not a shell.
        """
        if self.semgrep_rules_volume:
            # AIR-04: local rules replace the registry packs. AIR-08: with the bundled open rules beside them.
            return (SEMGREP_LOCAL_RULES_PATH, SEMGREP_BUNDLED_RULES_PATH)
        return self._semgrep_configured_rulesets()

    @property
    def semgrep_exclude(self) -> str:
        return str(self._get('MANUAL_SCAN_SEMGREP_EXCLUDE', '')).strip()

    @property
    def semgrep_exclude_rules(self) -> str:
        return str(self._get('MANUAL_SCAN_SEMGREP_EXCLUDE_RULES', '')).strip()

    @property
    def scanner_db_volume(self) -> str:
        """AIR-06: `pvc/<name>` holding the Trivy and OSV databases; set, both scanners run offline from it."""
        return str(self._get('MANUAL_SCAN_SCANNER_DB_VOLUME', '') or '').strip()

    @property
    def trivy_db_repository(self) -> str:
        return str(self._get('MANUAL_SCAN_TRIVY_DB_REPOSITORY', '')).strip()

    @property
    def build_sca_enabled(self) -> bool:
        return self._get_bool('MANUAL_SCAN_BUILD_SCA_ENABLED', False)

    @property
    def public_clone_enabled(self) -> bool:
        """MS-PUBLIC-01: whether a public repository on a `connections.PUBLIC_SCAN_HOSTS` host whose host has no
        connection is read and cloned without a credential (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, off by default)."""
        return self._get_bool('MANUAL_SCAN_PUBLIC_CLONE_ENABLED', default_of('MANUAL_SCAN_PUBLIC_CLONE_ENABLED'))

    @property
    def build_registry_profile(self) -> str:
        """INT-09 K7: the installation's own Maven registry profile (`own_build_registry_profile`); '' when none."""
        return own_build_registry_profile()

    @property
    def build_registry(self):
        """Manual scan 07-2: the same profile as a dict of `BUILD_REGISTRY_FIELDS` (no credential), or None."""
        return own_build_registry()

    @property
    def build_image(self) -> str:
        """Manual scan 07-2: the build sandbox image (MANUAL_SCAN_BUILD_IMAGE), '' when not set."""
        return str(self._get('MANUAL_SCAN_BUILD_IMAGE', '') or '').strip()

    @property
    def nuget_registries(self):
        """MS-07N: the installation's own NuGet feed profiles (`own_nuget_registries`, no credential), [] when none."""
        return own_nuget_registries()

    @property
    def image_scan_enabled(self) -> bool:
        return self._get_bool('MANUAL_SCAN_IMAGE_SCAN_ENABLED', False)

    def report_kinds_for(self, scanner: str):
        return tuple(REPORT_KINDS_BY_SCANNER.get(scanner, ()))


def semgrep_ruleset_options(settings):
    """Return the selectable rulesets and their user-facing focus labels.

    The built-in registry packs remain stable API/UI vocabulary.  Values an
    administrator adds to the existing setting are also selectable, but are
    labelled as organization/custom because the application cannot infer their
    policy intent from a URL or registry identifier.
    """
    volume = str(getattr(settings, 'semgrep_rules_volume', '') or '')
    configured = tuple(settings.semgrep_rulesets)
    bundled = _bundled_option(SEMGREP_BUNDLED_RULES_PATH in configured, bundled_rules_may_be_missing(settings))
    if volume:
        local = {
            'value': SEMGREP_LOCAL_RULES_PATH,
            'focus': 'Local rules',
            'description': f'Rules mounted from {volume}; the Semgrep Registry is not used.',
            'selected': True,
        }
        return [local] + ([bundled] if bundled else [])
    # PROD-02-F2-4: the Registry's packs are offered only once an administrator turned them on; INT-09 K3: and, with
    # the intel feed on, only when an administrator also wrote one.
    catalog = SEMGREP_RULESET_CATALOG if getattr(settings, 'semgrep_registry_allowed', False) else ()
    options = [dict(item, selected=item['value'] in configured) for item in catalog]
    if bundled:
        options.append(bundled)
    known = {item['value'] for item in options}
    for value in configured:
        if value in known:
            continue
        options.append({
            'value': value,
            'focus': lazy_gettext('Organization / custom'),
            'description': lazy_gettext('Configured by an administrator for this instance.'),
            'selected': True,
        })
    return options


def normalize_semgrep_rulesets(values, settings):
    """Validate a per-scan Semgrep ruleset selection against the catalog."""
    if values is None:
        requested = list(settings.semgrep_rulesets)
    elif isinstance(values, str):
        requested = re.split(r'[,\n]+', values)
    else:
        requested = list(values)

    normalized = []
    for value in requested:
        if not isinstance(value, str):
            raise ManualScanConflict(N_('Each Semgrep ruleset must be a string.'))
        value = value.strip()
        if value and value not in normalized:
            normalized.append(value)

    if not normalized:
        raise ManualScanConflict(N_('Select at least one Semgrep ruleset.'))
    if len(normalized) > 8:
        raise ManualScanConflict(N_('At most 8 Semgrep rulesets may be selected.'))

    if getattr(settings, 'semgrep_rules_volume', ''):
        refuse_registry_rules_when_local(normalized)
    else:
        refuse_registry_rules(settings, normalized)
    allowed = {item['value'] for item in semgrep_ruleset_options(settings)}
    unknown = [value for value in normalized if value not in allowed]
    if unknown:
        raise ManualScanConflict(N_('Semgrep ruleset is not allowed for this instance: %(rulesets)s'),
                                 rulesets=', '.join(unknown))
    return tuple(normalized)


def get_settings(app=None) -> ManualScanSettings:
    service = None
    if app is not None:
        try:
            service = app.config.get('SETTINGS_SERVICE')
        except Exception:  # pragma: no cover
            service = None
    return ManualScanSettings(service)


# ---------------------------------------------------------------------------
# Scope and ref validation -- the only place user input becomes scan arguments
# ---------------------------------------------------------------------------
MAX_SCOPE_PATHS = 50
MAX_SCOPE_PATH_LENGTH = 512

#: Control characters and a NUL. A backslash is refused separately (Windows
#: separator and an escape in several scanners); a leading `-` because it would
#: be read as a flag wherever the path is appended to an argv list.
_CONTROL_CHARS = re.compile(r'[\x00-\x1f\x7f]')


def normalize_scope_paths(raw):
    """Turn a request's scope selection into an in-repo path list.

    Accepts a list or a comma/newline separated string. Returns a sorted,
    deduplicated list of relative paths, where an EMPTY LIST means "repository
    root" and is the only representation of it.

    Raises :class:`ScopeError` for anything that could leave the repository, be
    read as a command-line flag, or is simply not a usable path. Refusing is
    the point: a scan whose scope silently widened to the whole repository
    would report findings nobody asked for under a job that claims a narrower
    scope.
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = re.split(r'[,\n]', raw)
    elif isinstance(raw, (list, tuple, set)):
        parts = []
        for item in raw:
            if isinstance(item, str):
                parts.extend(re.split(r'[,\n]', item))
            elif item is not None:
                raise ScopeError(N_('Scope paths must be strings.'))
    else:
        raise ScopeError(N_('Scope must be a list of paths or a comma-separated string.'))

    normalized = []
    for part in parts:
        candidate = (part or '').strip()
        if not candidate:
            continue
        if len(candidate) > MAX_SCOPE_PATH_LENGTH:
            raise ScopeError(
                N_('Scope path is longer than %(max_scope_path_length)s characters.'), max_scope_path_length=MAX_SCOPE_PATH_LENGTH)
        if _CONTROL_CHARS.search(candidate):
            raise ScopeError(N_('Scope path contains a control character: %(candidate)r'), candidate=candidate)
        if '\\' in candidate:
            raise ScopeError(N_('Scope path must use forward slashes: %(candidate)r'), candidate=candidate)
        while candidate.startswith('./'):
            candidate = candidate[2:]
        if candidate in ('/', '.'):
            # The repository root, i.e. the empty selection.
            continue
        if candidate.startswith('/'):
            # A leading '/' outside the bare root is refused rather than
            # silently reinterpreted as repository-relative: the scope recorded
            # on the job must be the scope that was asked for, and quietly
            # dropping a character from a path is how a scan ends up covering
            # something nobody selected.
            raise ScopeError(
                N_('Scope path must be repository-relative, not absolute: %(candidate)r'), candidate=candidate)
        candidate = candidate.strip('/')
        if not candidate:
            continue
        if candidate.startswith('-'):
            raise ScopeError(N_('Scope path may not start with "-": %(candidate)r'), candidate=candidate)
        segments = candidate.split('/')
        if any(segment in ('', '.', '..') for segment in segments):
            raise ScopeError(
                N_('Scope path may not contain empty, "." or ".." segments: %(candidate)r'), candidate=candidate)
        normalized.append('/'.join(segments))

    unique = sorted(set(normalized))
    if len(unique) > MAX_SCOPE_PATHS:
        raise ScopeError(N_('At most %(max_scope_paths)s scope paths may be selected.'), max_scope_paths=MAX_SCOPE_PATHS)
    return unique


def scope_outside_repo(scope_paths, reported_paths):
    """Reported paths that fall outside the requested scope.

    A scope the runner did not honour shows up here instead of quietly
    reporting on more of the repository than was asked for.
    """
    if not scope_paths:
        return []
    outside = []
    for path in reported_paths or []:
        normalized = (path or '').strip().lstrip('./')
        if not normalized:
            continue
        if not any(normalized == prefix or normalized.startswith(prefix + '/')
                   for prefix in scope_paths):
            outside.append(normalized)
    return sorted(set(outside))


MAX_REF_LENGTH = 255
_SHA_RE = re.compile(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$')


def validate_ref(ref) -> str:
    """Validates a branch/tag name before it is used as a scan argument."""
    candidate = (ref or '').strip()
    if not candidate:
        raise ScopeError(N_('A branch or tag is required.'))
    if len(candidate) > MAX_REF_LENGTH:
        raise ScopeError(N_('Ref is longer than %(max_ref_length)s characters.'), max_ref_length=MAX_REF_LENGTH)
    if _CONTROL_CHARS.search(candidate):
        raise ScopeError(N_('Ref contains a control character.'))
    if candidate.startswith('-') or candidate.startswith('/'):
        raise ScopeError(N_('Ref may not start with "-" or "/": %(candidate)r'), candidate=candidate)
    if '\\' in candidate or '..' in candidate or '@{' in candidate:
        raise ScopeError(N_('Ref contains a forbidden sequence: %(candidate)r'), candidate=candidate)
    return candidate


def validate_commit_sha(sha) -> str:
    """A resolved commit must be a full hex SHA, never a short name or a ref."""
    candidate = (sha or '').strip().lower()
    if not _SHA_RE.match(candidate):
        raise ScmTargetError(N_('The ref did not resolve to an immutable commit SHA.'))
    return candidate


def resolve_scm_target(environment, settings=None, gitlab_host=None, allow_public=False):
    """Validates the Environment's stored SCM connection.

    Returns ``{'uri', 'host', 'project_path', 'connection_id'}``. The address is
    *read from the Environment*, never from the request: a requester picks a ref
    and a scope, not a repository. Since INTG-03 part D the host has to belong to
    a connection (`connections.by_host`: a saved one in Integrations › Connections,
    or the legacy `GITLAB_URL` one) that is enabled, reads repositories
    (`scm_enabled`) and whose provider has an `ScmProvider`; a host with no
    connection is refused, so a stale or mistyped URI is refused here rather than
    cloned by a runner. `connection_id` is the saved connection's id, None for
    the legacy one; the job keeps only `scm_host` and dispatch finds the
    connection again by it.

    sec-082b L3: the address is https (plain http only to loopback, for a test's
    server) and on the connection's own port: a runner clones it with the
    connection's token, which must reach neither the network unencrypted nor
    another service on the same host. Bitbucket and Azure DevOps scans clone the
    connection's own address anyway (`scan_runner_service.CLONE_URL_PROVIDERS`).

    `gitlab_host` is for tests: it stands in for the connection table with one
    enabled GitLab connection on that host (an address with or without a
    scheme), and reads no database. `''` stands for no connection at all.

    MS-PUBLIC-01: `allow_public=True` (only `manual_scan_scm_service.prepare_and_enqueue`, the Run scan preview and
    scan readiness pass it) lets a host of `connections.PUBLIC_SCAN_HOSTS` without a connection through as the
    anonymous connection (`connections.public_scan_connection`) while `MANUAL_SCAN_PUBLIC_CLONE_ENABLED` is on; the
    dict then carries `anonymous: True`. A saved connection of the host, enabled or not, or a legacy one that reads
    repositories, keeps today's rules and sentences; only the issues-only legacy `GITHUB_API_TOKEN` connection does not
    stand in the way (`_public_scan_allowed`). Every other caller keeps `allow_public=False` and never sees it.
    """
    from urllib.parse import urlparse

    uri = (getattr(environment, 'source_code_management_uri', None) or '').strip()
    if not uri:
        raise ScmTargetError(
            N_('This Environment has no source code management URI configured; set it in the Environment settings before running a scan.'))

    parsed = urlparse(uri)
    if parsed.scheme not in ('http', 'https'):
        raise ScmTargetError(N_('SCM URI must be http(s): %(uri)r'), uri=uri)
    if parsed.query or parsed.fragment:
        raise ScmTargetError(N_('SCM URI may not carry a query string or fragment.'))
    if not parsed.netloc:
        raise ScmTargetError(N_('SCM URI has no host: %(uri)r'), uri=uri)
    if parsed.username or parsed.password:
        # Credentials in a stored URI leak into logs and into the Pod spec.
        raise ScmTargetError(N_('SCM URI may not embed credentials.'))
    if parsed.scheme == 'http' and not _is_loopback_host(parsed.hostname):
        # sec-082b L3: the runner clones with the connection's token, and git answers a 401 over plain http with it.
        raise ScmTargetError(
            N_('SCM URI must be https: the scan clones with the connection\'s token, which plain http would send '
               'unencrypted: %(uri)r'), uri=uri)
    try:
        uri_port = parsed.port or _DEFAULT_PORTS[parsed.scheme]
    except ValueError:
        raise ScmTargetError(N_('SCM URI has a port that is not a valid number: %(uri)r'), uri=uri) from None

    project_path = parsed.path.strip('/')
    if project_path.endswith('.git'):
        project_path = project_path[:-4]
    if not project_path or '/' not in project_path:
        raise ScmTargetError(
            N_('SCM URI must point at a GitLab project path (namespace/project): %(uri)r'), uri=uri)
    if _CONTROL_CHARS.search(project_path) or '..' in project_path:
        raise ScmTargetError(N_('SCM URI path is not a valid project path.'))

    connection = _scm_connection(parsed.hostname, settings, gitlab_host, allow_public=allow_public)
    from services.integrations.connections import PublicScanConnection
    anonymous = isinstance(connection, PublicScanConnection)
    expected_port = _connection_port(connection)
    if expected_port is not None and uri_port != expected_port:
        # sec-082b L3: the host matched, but another port is another service; the token goes only to the connection.
        raise ScmTargetError(
            N_('SCM URI uses port %(port)s, but the connection for %(host)s is on port %(expected)s: a scan clones only '
               'from its connection\'s own address.'), port=uri_port, host=parsed.hostname, expected=expected_port)
    if connection.provider == 'github' and project_path.count('/') != 1:
        # INTG-04 part C: GitHub has no subgroups. A third segment is a page of the repository (`/tree/main`) or a
        # typo; cloning `owner/repo` instead would scan something other than what the Environment names.
        raise ScmTargetError(
            N_('A GitHub repository address ends in owner/repo, with nothing after it: %(uri)r'),
            uri=uri)
    if connection.provider == 'azure_devops':
        # INTG-07 part C (§3.3): only the connection's own organization or collection, and only
        # `.../<project>/_git/<repository>`. Kept in one form (`<org or collection path>/<project>/_git/<repo>`)
        # whatever host the address is on (`{org}.visualstudio.com` included), so reading it never depends on the host.
        from services.integrations.scm.azure_devops import canonical_path
        canonical = canonical_path(connection, project_path, parsed.hostname)
        if canonical is None:
            raise ScmTargetError(
                N_("An Azure DevOps repository address is the connection's organization or collection, then "
                   "<project>/_git/<repository>, with nothing after it: %(uri)r"), uri=uri)
        project_path = canonical
    if connection.provider == 'bitbucket':
        # INTG-08 part C (§3.3): only the connection's own workspace (Cloud) or context path (Data Center), kept as
        # `<workspace>/<repo>`, `<KEY>/<slug>` or `~<user>/<slug>` whichever address shape the Environment names. The
        # runner clones the provider's clone address (`clone_options`), not this one: a Data Center web address is not
        # a git endpoint (D12).
        from services.integrations.scm.bitbucket import canonical_path as bitbucket_path
        canonical = bitbucket_path(connection, project_path, parsed.hostname)
        if canonical is None:
            raise ScmTargetError(
                N_("A Bitbucket repository address is one of the connection's own repositories: "
                   "<workspace>/<repository> on Bitbucket Cloud, or projects/<KEY>/repos/<slug>, "
                   "users/<user>/repos/<slug> or scm/<key>/<slug>.git under the connection's address on Data "
                   "Center: %(uri)r"), uri=uri)
        project_path = canonical
    target = {'uri': uri, 'host': parsed.hostname, 'project_path': project_path,
              'connection_id': getattr(connection, 'id', None)}
    if anonymous:
        # MS-PUBLIC-01: the key exists only for the anonymous connection, so every other target is the dict it was.
        target[TARGET_ANONYMOUS_KEY] = True
    return target


#: MS-PUBLIC-01: the key `resolve_scm_target` adds (True) for a public repository read without a credential.
TARGET_ANONYMOUS_KEY = 'anonymous'


def _public_scan_allowed(connection, host, settings):
    """MS-PUBLIC-01 (plan 3.1): whether a scan of `host` may go through the anonymous connection: the switch is on, the
    host is in `connections.PUBLIC_SCAN_HOSTS`, and the host has no connection that reads repositories. The issues-only
    legacy `GITHUB_API_TOKEN` connection is no connection for this; a saved one is, enabled or not (an administrator
    who turned it off decided so), and so is a legacy one that reads repositories (`GITLAB_URL` on gitlab.com)."""
    from services.integrations import connections
    if connection is not None:
        issues_only_legacy_github = (getattr(connection, 'legacy', False) and connection.provider == 'github'
                                     and not connection.scm_enabled)
        if not issues_only_legacy_github:
            return False
    if not connections.public_scan_host(host):
        return False
    return public_clone_enabled(settings)


def public_scan_allowed(host, settings=None):
    """ONBOARD-01-F1: `_public_scan_allowed` for a caller that has a host and no Environment yet (the onboarding wizard's
    repository step): the same three conditions, with the host's connection looked up as `_scm_connection` does."""
    from services.integrations import connections
    if settings is None:
        settings = get_settings()
    if not public_clone_enabled(settings):
        return False
    return _public_scan_allowed(connections.by_host(host, getattr(settings, '_svc', None)), host, settings)


def public_clone_enabled(settings=None):
    """`MANUAL_SCAN_PUBLIC_CLONE_ENABLED` read through the manual scan settings `settings` (a fresh read when None).
    An object without the property reads as off: the anonymous path is never opened by a settings stand-in."""
    if settings is None:
        settings = get_settings()
    return bool(getattr(settings, 'public_clone_enabled', False))


#: MS-PUBLIC-01: the snapshot key a job read and cloned without a credential freezes (True), at enqueue. Absent on every
#: other job, so its snapshot, its Job and its runner answer are what they were.
CLONE_ANONYMOUS_KEY = 'clone_anonymous'
#: MS-PUBLIC-01 S8: a tokenless job gets no build sandbox (it runs repository code and reaches the installation's own
#: package registry credential).
PUBLIC_CLONE_NO_BUILD = N_('A scan without a token does not build the repository: choose a scanner that reads files, '
                           'or add a connection for %(host)s.')
#: MS-PUBLIC-01 S9: the switch was turned off between the queue and the dispatch; the job ends.
PUBLIC_CLONE_TURNED_OFF = N_('Scanning public repositories without a token was turned off before this scan started.')
#: MS-PUBLIC-01: the job's host is no longer one of the public scan hosts (the constant list shrank in a release).
PUBLIC_CLONE_HOST_NOT_LISTED = N_('%(host)s is not scanned without a token any more: add a connection for %(host)s '
                                  'and run the scan again.')
#: MS-PUBLIC-01 review (finding 5): a connection was saved for the job's host between the queue and the dispatch (or
#: before a Retry); the job ends, and a new run goes through that connection's rules.
PUBLIC_CLONE_HOST_HAS_CONNECTION = N_('%(host)s has a connection now, so this scan was not cloned without a token: '
                                      'run the scan again.')


def clone_is_anonymous(job):
    """Whether `job` froze a tokenless clone (`CLONE_ANONYMOUS_KEY`). A DAST job clones nothing and never is."""
    if getattr(job, 'kind', None) == JOB_KIND_DAST:
        return False
    return (getattr(job, 'config_snapshot', None) or {}).get(CLONE_ANONYMOUS_KEY) is True


def anonymous_clone_refusal(job, settings=None):
    """MS-PUBLIC-01: the dispatch gate's question for a tokenless job, asked on both paths (`prepare_dispatch`): None
    while the switch is still on, the job's host is still a public scan host and the host still has no connection
    that reads repositories (the three conditions of the queue, `_public_scan_allowed`); otherwise the fixed sentence
    the job ends with. A build sandbox frozen anyway (it is refused at the queue) ends it too.

    Review finding 5: a connection saved for the host after the job was queued (enabled or not: an administrator who
    saved one decided how that host is read) ends the job here, at its first dispatch and at a later Retry alike. The
    job is never given that connection's token instead: its ref and tree were read without one."""
    from services.integrations import connections
    if settings is None:
        settings = get_settings()
    if not public_clone_enabled(settings):
        return LocalizedError(PUBLIC_CLONE_TURNED_OFF)
    host = str(getattr(job, 'scm_host', None) or '')
    if not connections.public_scan_host(host):
        return LocalizedError(PUBLIC_CLONE_HOST_NOT_LISTED, host=host)
    if not _public_scan_allowed(connections.by_host(host, getattr(settings, '_svc', None)), host, settings):
        return LocalizedError(PUBLIC_CLONE_HOST_HAS_CONNECTION, host=host)
    snapshot = getattr(job, 'config_snapshot', None) or {}
    scanners = snapshot.get('scanners') or [getattr(task, 'scanner', None) for task in getattr(job, 'tasks', None) or []]
    if 'Dependency-Check' in scanners or 'build_nuget_registries' in snapshot:
        return LocalizedError(PUBLIC_CLONE_NO_BUILD, host=host)
    return None


def _scm_connection(host, settings, gitlab_host, allow_public=False):
    """The connection a scan of `host` clones through, or `ScmTargetError` saying why there is none (INTG-03 D).

    With `allow_public` the anonymous connection of a public scan host (MS-PUBLIC-01) when `_public_scan_allowed`
    says so; otherwise, and for every caller without it, exactly today's connection and sentences."""
    from services.integrations import connections, providers
    from services.integrations.urls import normalise_host

    if gitlab_host is not None:
        # Tests: one enabled GitLab connection on `gitlab_host`, or none for ''.
        expected = (gitlab_host or '').strip()
        connection = None
        if expected:
            expected_host = _address_host(expected)
            if expected_host and normalise_host(host) == expected_host:
                connection = connections.legacy_gitlab_connection(
                    expected if '//' in expected else f'https://{expected}')
    else:
        service = getattr(settings, '_svc', None) if settings is not None else None
        connection = connections.by_host(host, service)

    if allow_public and _public_scan_allowed(connection, host, settings):
        return connections.public_scan_connection(host)
    if connection is None:
        raise ScmTargetError(
            N_('There is no connection for %(host)s: add one in Integrations › Connections before scanning its '
               'repositories.'), host=host)
    if not connection.enabled:
        raise ScmTargetError(N_('The connection for %(host)s is disabled (Integrations › Connections).'), host=host)
    if not connection.scm_enabled:
        if getattr(connection, 'legacy', False):
            # The legacy GitHub, Jira or Azure DevOps setting serves issues (or advisories), not repositories.
            raise ScmTargetError(
                N_('Scans on %(host)s need a connection that reads repositories: add one in Integrations › '
                   'Connections.'), host=host)
        raise ScmTargetError(
            N_('The connection for %(host)s does not read repositories: turn on its SCM capability in Integrations › '
               'Connections.'), host=host)
    spec = providers.PROVIDERS.get(connection.provider)
    if spec is None or not spec.scm_class:
        # scanner_is_supported's rule: refuse what cannot be done rather than accept it and clone nothing.
        raise ScmTargetError(N_('Scans on %(provider)s repositories are not supported yet.'),
                             provider=providers.label_of(connection.provider))
    return connection


_DEFAULT_PORTS = {'http': 80, 'https': 443}


def _is_loopback_host(host):
    """Whether `host` is loopback: the only place a scan may clone over plain http (a test's server)."""
    import ipaddress
    if (host or '').lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _connection_port(connection):
    """The port of the connection's own (web) address, its scheme's default when it names none; None when it has no
    address to read."""
    from urllib.parse import urlsplit
    address = str(getattr(connection, 'web_url', None) or getattr(connection, 'api_url', None) or '').strip()
    if not address:
        return None
    try:
        parts = urlsplit(address if '//' in address else f'https://{address}')
        return parts.port or _DEFAULT_PORTS.get(parts.scheme.lower())
    except ValueError:
        return None


def _address_host(address):
    """The host of an address written with or without a scheme, as connections compare hosts; '' when it has none."""
    from urllib.parse import urlparse
    from services.integrations.urls import normalise_host
    try:
        return normalise_host(urlparse(address if '//' in address else f'https://{address}').hostname)
    except ValueError:
        return ''


def environment_project_id(environment):
    """The `NativeProject` id behind an Environment.

    Delegates to `utils.auth._resolve_environment_project_id` on purpose: that
    helper prefers `environment.product_id` and only falls back to the legacy
    engagement chain when it is unset. Re-deriving the rule here is how a
    bug repeated across ~25 call sites happened.
    """
    from utils.auth import _resolve_environment_project_id
    return _resolve_environment_project_id(environment)


# ---------------------------------------------------------------------------
# State machine
# ---------------------------------------------------------------------------
def _path_to(current, target):
    """Breadth-first path through STATUS_TRANSITIONS, or None.

    Used by `advance_to` so a convenience caller can say "this job is now
    succeeded" without hand-writing every intermediate hop -- the intermediate
    hops still happen, which keeps the recorded history a legal walk rather
    than a jump the table does not allow.
    """
    if current == target:
        return []
    if current in TERMINAL_STATUSES:
        return None
    seen = {current}
    queue = [(current, [])]
    while queue:
        node, path = queue.pop(0)
        for nxt in STATUS_TRANSITIONS.get(node, ()):
            if nxt in seen:
                continue
            if nxt == target:
                return path + [nxt]
            seen.add(nxt)
            queue.append((nxt, path + [nxt]))
    return None


def apply_transition(session, job, new_status, *, error=None, now=None):
    """Move a job one legal step. Returns True when the job ends up there.

    Two rules matter more than the table:

    * A terminal job is never moved again. A late callback cannot undo an
      explicit cancel or a timeout, and reconciliation cannot overwrite a
      status derived from a committed import.
    * Entering a terminal state releases the Environment's active slot, so a
      cancelled or finished job leaves nothing that could still start a scan.
      The callback credential is revoked only for `CREDENTIAL_REVOKING_STATUSES`
      -- see that constant for why a successful job keeps its own.
    """
    now = now or _now()
    if new_status not in ManualScanJob.ALL_STATUSES:
        logger.warning('Manual scan: refusing unknown status %r', new_status)
        return False
    if job.status == new_status:
        return True
    if job.status in TERMINAL_STATUSES:
        logger.info('Manual scan job %s is terminal (%s); ignoring transition to %s',
                    job.id, job.status, new_status)
        return False
    if new_status not in STATUS_TRANSITIONS.get(job.status, frozenset()):
        logger.info('Manual scan job %s: illegal transition %s -> %s',
                    job.id, job.status, new_status)
        return False

    job.status = new_status
    job.updated_at = now
    if new_status == RUNNING and job.started_at is None:
        job.started_at = now
    if error is not None:
        job.error, job.error_i18n = stored_error(error)
    if new_status in TERMINAL_STATUSES:
        job.finished_at = now
        release_active_slot(session, job.environment_id, job_id=job.id)
        if new_status in CREDENTIAL_REVOKING_STATUSES:
            revoke_credentials(session, job, now=now)
    elif new_status == FAILED:
        # Parked, not finished -- and it no longer holds the Environment. A
        # failed job that kept its slot would block every future scan of that
        # Environment until somebody noticed, while the retry path is perfectly
        # able to take the slot again (and becomes dead_letter if it cannot).
        # The credential stays valid until its own expiry so a report already
        # in flight from the failed attempt can still be delivered.
        release_active_slot(session, job.environment_id, job_id=job.id)
    return True


def advance_to(session, job, target, *, error=None, now=None):
    """Walk the legal path from the job's current state to `target`."""
    if job.status == target:
        return True
    if job.status in TERMINAL_STATUSES:
        return False
    path = _path_to(job.status, target)
    if path is None:
        logger.info('Manual scan job %s: no legal path %s -> %s',
                    job.id, job.status, target)
        return False
    for step in path:
        if not apply_transition(session, job, step, error=error, now=now):
            return False
    return True


def task_is_finished(task) -> bool:
    return task.status in (ManualScanTask.STATUS_SUCCEEDED,
                           ManualScanTask.STATUS_FAILED,
                           ManualScanTask.STATUS_TIMED_OUT,
                           ManualScanTask.STATUS_CANCELLED,
                           ManualScanTask.STATUS_SKIPPED)


def derive_final_status(job):
    """The status a job's own tasks say it reached, or None while unfinished.

    Findings being found is not a failure: a task that delivered its report
    succeeded, however many findings it carried. Only delivery and import
    outcome is read here.
    """
    tasks = list(job.tasks)
    if not tasks:
        return None
    if any(not task_is_finished(task) for task in tasks):
        return None
    delivered = [t for t in tasks if t.status == ManualScanTask.STATUS_SUCCEEDED]
    failed = [t for t in tasks if t.status in ManualScanTask.FAILURE_STATUSES]
    if not failed:
        return SUCCEEDED
    if delivered:
        return PARTIAL_SUCCESS
    return FAILED


def refresh_job_status(session, job, *, now=None, error=None):
    """Recompute the job status from its tasks and apply it.

    Returns the job's status afterwards (unchanged when it is still working or
    already terminal).
    """
    if job.status in TERMINAL_STATUSES:
        return job.status
    target = derive_final_status(job)
    if target is None:
        if job.status == QUEUED and any(t.status != ManualScanTask.STATUS_PENDING
                                        for t in job.tasks):
            advance_to(session, job, RUNNING, now=now)
        elif job.status in (DISPATCHING, RUNNING) and any(
                t.status in (ManualScanTask.STATUS_RUNNING,
                             ManualScanTask.STATUS_IMPORTING)
                for t in job.tasks):
            # A report is being received: the job is in its importing phase.
            if job.status == RUNNING:
                advance_to(session, job, IMPORTING, now=now)
        return job.status
    advance_to(session, job, target, now=now, error=error)
    dead_letter_refused_login(session, job, now=now)
    return job.status


def dead_letter_refused_login(session, job, *, now=None):
    """DAST-20-D-F2: a job that just failed because its scan login was refused (`dast_login_service.AUTH_NO_RETRY`)
    goes to dead letter at once, with the refusal's sentence and why it was not retried: the same login would be
    refused again and, with the password grant, cost a second failed login at the identity provider. `grant_failed`
    (no answer, no token) is a passing fault and keeps its budgeted retry. Returns True when the job was dead-lettered
    here. A person's Retry is unaffected (`reset_for_manual_retry` starts a fresh run).

    The same path serves a refused API document (DAST-20-E follow-up, `dast_api_spec.no_retry_errors`: run-scanner's
    exit 79, e.g. a document of writes only, a server off the target): the same document is refused again.

    And the same path serves a Trivy Image task whose registry has no such image (MS-IMAGE-NOT-FOUND,
    `scan_diagnostics_service.image_not_found_no_retry_errors`: the task stored `IMAGE_NOT_FOUND`): the same address is
    missing again. Any other failure of an image scan (a refused or wrong login, an unreachable registry, TLS, the
    vulnerability database) keeps its budgeted retry.

    And a third source (MS-PUBLIC-01): a tokenless job whose checkout failed for every task
    (`scan_diagnostics_service.anonymous_clone_no_retry_errors`): the repository is private, gone or renamed, and the
    same clone fails again."""
    if job.status != FAILED:
        return False
    if getattr(job, 'kind', None) == JOB_KIND_DAST:
        from services import dast_api_spec, dast_login_service
        errors = dast_login_service.no_retry_errors(job) or dast_api_spec.no_retry_errors(job)
    else:
        from services import scan_diagnostics_service
        errors = (scan_diagnostics_service.image_not_found_no_retry_errors(job)
                  or scan_diagnostics_service.anonymous_clone_no_retry_errors(job))
    if errors is None:
        return False
    return apply_transition(session, job, DEAD_LETTER, error=errors, now=now)


def failed_task_errors(job):
    """The reasons the stage shows for a job: every failed task's own sentences (its `error_i18n`, or its English
    `error`), each once. Empty when no failed task has one."""
    errors, seen = [], set()
    for task in job.tasks:
        if task.status not in ManualScanTask.FAILURE_STATUSES:
            continue
        stored = task.error_i18n if isinstance(task.error_i18n, list) else [task.error_i18n]
        items = [LocalizedError(item['msgid'], **(item.get('params') or {})) for item in stored
                 if isinstance(item, dict) and isinstance(item.get('msgid'), str)]
        for item in items or ([task.error] if task.error else []):
            if str(item) not in seen:
                seen.add(str(item))
                errors.append(item)
    return errors


def dead_letter_exhausted(session, job, *, now=None):
    """A failed job whose retry budget is gone goes to dead letter. Its own `error` is empty when the failure came
    from a task's callback (nothing named the job's reason then), so it takes the reasons the stage shows
    (DAST-20-E-F2); an error it already has stays."""
    error = None if job.error else (failed_task_errors(job) or None)
    return advance_to(session, job, DEAD_LETTER, error=error, now=now)


def retry_exhausted_status(job):
    """Where a failed job goes once its retry budget is gone.

    The retry budget is a contract, not a suggestion: `failed` is only reached
    while another attempt may still be dispatched, and the terminal
    `dead_letter` is what a job becomes when it cannot.
    """
    return DEAD_LETTER if job.attempt >= job.max_attempts else FAILED


def retry_available(job) -> bool:
    """True when this job still has an attempt left to spend."""
    return job.status in (FAILED, QUEUED) and job.attempt < job.max_attempts


#: Statuses in which a stored job `error` can only be an earlier attempt's: the job was retried (`attempt` above 1) and
#: the attempt now running, or the one that ended the job, did not fail. `failed` (parked), `timed_out`, `dead_letter`
#: and `partial_success` are not here: their error is the current news.
_EARLIER_ATTEMPT_STATUSES = frozenset({DISPATCHING, RUNNING, IMPORTING, SUCCEEDED})


def error_is_from_earlier_attempt(job) -> bool:
    """True when `job.error` is what an earlier attempt ended with, not the job's present state (RUNNER-01 finding 3).

    The error is written when an attempt fails and is not cleared by an automatic retry (`prepare_dispatch` resets the
    tasks only; a manual Retry clears it), so a job that went on to succeed still holds it. The column carries no
    attempt number, and a later attempt that failed without a sentence of its own leaves the older one in place, so
    this says only "an attempt before the current one"."""
    return bool(job.error) and int(job.attempt or 0) > 1 and job.status in _EARLIER_ATTEMPT_STATUSES


def earlier_attempt_note(job, reason):
    """The sentence under which `reason` (the job's stored error, already localized and masked) is shown when
    `error_is_from_earlier_attempt`. With two attempts spent only attempt 1 can have written it and it is named;
    after that the text says "an earlier attempt", because the column cannot tell which."""
    if int(job.attempt or 0) == 2:
        return gettext('Attempt %(n)s ended: %(reason)s', n=1, reason=reason)
    return gettext('An earlier attempt ended: %(reason)s', reason=reason)


def reset_for_manual_retry(session, job, *, now=None):
    """Reset a failed/dead-lettered scan for an explicit operator retry.

    Automatic retries remain bounded by ``max_attempts``. A person choosing
    Retry starts a fresh bounded run while preserving prior report receipts
    and log archives for audit/history.
    """
    now = now or _now()
    if job.status not in (FAILED, DEAD_LETTER, TIMED_OUT):
        return False
    # Keep the historical attempt numbers so the next dispatch gets a fresh
    # deterministic Kubernetes Job name (mscan-<id>-2, ...), rather than
    # accidentally adopting the failed Job left by the previous run.
    previous_attempts = [int(job.attempt or 0)]
    previous_attempts.extend(int(report.attempt or 0) for report in job.reports)
    previous_attempts.extend(int(task.attempt or 0) for task in job.tasks)
    job.status = QUEUED
    job.attempt = max(previous_attempts)
    # A fresh bounded run gets a fresh deadline. The enqueue-time deadline is
    # long gone for a timed-out or old job: the callback credential would be
    # born expired, the Kubernetes Job would get a 60 s deadline and the next
    # reconcile pass would time it out. Automatic retries keep the old one.
    job.deadline_at = now + timedelta(minutes=get_settings().job_timeout_minutes)
    job.error = job.error_i18n = None
    job.finished_at = None
    job.started_at = None
    job.queued_at = now
    job.updated_at = now
    job.k8s_job_name = None
    job.k8s_submitted_at = None
    # RUNNER-01: the last runner's record belongs to the run being replaced (NULL on a job that never had a runner).
    job.runner_id = None
    job.runner_system_id = None
    job.runner_leased_at = None
    job.runner_state = None
    job.runner_failure_reason = None
    job.lease_owner = None
    job.lease_expires_at = None
    job.cancel_requested_at = None
    job.cancel_reason = None
    job.resources_cleaned_at = None
    for task in job.tasks:
        task.status = ManualScanTask.STATUS_PENDING
        task.attempt = 0
        task.error = task.error_i18n = None
        task.maven_missing_parents = None
        task.exit_code = None
        task.started_at = None
        task.finished_at = None
    session.commit()
    return True


# ---------------------------------------------------------------------------
# Single active job per Environment: an INSERT, not a check-then-insert
# ---------------------------------------------------------------------------
def active_slot_for(session, environment_id):
    """The Environment's active slot row, if any. Diagnostics only."""
    return session.get(ManualScanActiveSlot, environment_id)


def reserve_active_slot(session, environment_id, *, job_id=None, generation=0):
    """Reserve the Environment's active slot.

    Returns True when this caller took it. The guarantee is the primary key:
    the INSERT is the reservation, so two workers racing here cannot both
    succeed. A caller that loses gets False and must NOT treat its own job as
    started.

    Only a primary-key conflict means "someone else holds the slot". Any other
    integrity error -- a dangling `job_id`, a NOT NULL violation -- is a real
    fault and is re-raised. Swallowing those as a lost race is how a genuine bug
    ends up reported to the user as "a scan is already running for this
    environment", which is both wrong and very hard to trace back. PostgreSQL
    enforces the foreign key that SQLite did not, which is what surfaced this.

    The session is left usable when the insert is refused (rollback + re-add is
    the caller's job; `enqueue_manual_scan` does exactly that).
    """
    from sqlalchemy.exc import IntegrityError

    existing = session.get(ManualScanActiveSlot, environment_id)
    if existing is not None:
        if job_id is not None and existing.job_id == job_id:
            return True
        # Expire whatever the identity map is holding for this primary key, so
        # the row we are about to insert is not shadowed by a stale instance.
        session.expire(existing)

    try:
        with session.begin_nested():
            # The INSERT is the reservation. Doing it through Core (rather than
            # session.add of a second ORM instance for the same primary key)
            # keeps the identity map out of the race entirely.
            session.execute(db.insert(ManualScanActiveSlot).values(
                environment_id=environment_id,
                job_id=job_id,
                generation=generation,
                acquired_at=_now(),
            ))
    except IntegrityError as exc:
        if _is_unique_violation(exc):
            return False
        raise
    return True


def _is_unique_violation(error):
    """True when this IntegrityError is a duplicate key, not another constraint.

    psycopg2 exposes SQLSTATE on the wrapped driver error; 23505 is
    unique_violation. The class name is checked too so the helper keeps working
    with drivers that do not carry `pgcode`.
    """
    original = getattr(error, 'orig', None)
    pgcode = getattr(original, 'pgcode', None)
    if pgcode is not None:
        return pgcode == '23505'
    return type(original).__name__ == 'UniqueViolation'


#: RUNNER-01 F11: the SQLSTATEs of a transaction PostgreSQL rolled back because it collided with another one: chosen as
#: a deadlock's victim (40P01) or a serialization failure (40001). Nothing of that transaction was kept, so running it
#: again is correct; any other error is not this.
LOCK_CONFLICT_SQLSTATES = frozenset({'40P01', '40001'})
_LOCK_CONFLICT_CLASSES = frozenset({'DeadlockDetected', 'SerializationFailure'})


def is_lock_conflict(error):
    """True when `error`, the driver error it wraps (`orig`), or an exception it was raised from or during carries one
    of `LOCK_CONFLICT_SQLSTATES` (or is psycopg2's class for it, which a hand-made error has without a `pgcode`). The
    chain is followed because the import pipeline may raise its own exception from the database's."""
    seen = 0
    pending = [error]
    while pending and seen < 12:
        candidate = pending.pop()
        seen += 1
        if candidate is None:
            continue
        if getattr(candidate, 'pgcode', None) in LOCK_CONFLICT_SQLSTATES \
                or type(candidate).__name__ in _LOCK_CONFLICT_CLASSES:
            return True
        pending.extend([getattr(candidate, 'orig', None), candidate.__cause__, candidate.__context__])
    return False


def lock_job_row(session, job):
    """RUNNER-01 F11: lock the job's row for this transaction (`FOR NO KEY UPDATE`, the lock an UPDATE of the row takes)
    and read it fresh; returns the job.

    One lock order for every writer of a job: the job row first, then its credentials and tasks (a flush writes a
    job's tasks in primary key order), then its receipts and its Environment's slot. The runner's job calls take the
    row first (`runner_lease_service.authorize_job_call`, `FOR UPDATE`), and so does the report callback before it
    marks its task (`manual_scan_callback_service`). The callback used to write the task first and the job at its
    commit, the reverse of the state report's order: job 37's first attempt died as the deadlock's victim.
    `NO KEY` because no key changes: an INSERT of a row that refers to the job (a receipt, a trace chunk) is not held
    up by it."""
    from sqlalchemy import select
    return session.execute(select(ManualScanJob).where(ManualScanJob.id == job.id)
                           .with_for_update(key_share=True)
                           .execution_options(populate_existing=True)).scalars().one()


def release_active_slot(session, environment_id, *, job_id=None):
    """Free the Environment's active slot.

    When `job_id` is given the slot is only released if it still belongs to
    that job, so a late reconcile of an old job cannot free the slot of the job
    that legitimately holds it now.
    """
    slot = session.get(ManualScanActiveSlot, environment_id)
    if slot is None:
        return False
    if job_id is not None and slot.job_id is not None and slot.job_id != job_id:
        logger.info('Manual scan: not releasing slot for environment %s; it belongs '
                    'to job %s, not %s', environment_id, slot.job_id, job_id)
        return False
    session.delete(slot)
    return True


# ---------------------------------------------------------------------------
# Callback credentials
# ---------------------------------------------------------------------------
def hash_callback_token(raw_token: str) -> str:
    """SHA-256 of a raw callback token. Same construction as `ApiToken`."""
    return hashlib.sha256((raw_token or '').strip().encode('utf-8')).hexdigest()


def issue_callback_credential(session, job, *, settings=None, ttl_seconds=None,
                              now=None, commit=True):
    """Issue the job-scoped callback credential.

    Returns ``(credential, raw_token)``. The raw token is shown to nobody: it
    goes into the runner's Secret, so it is only ever returned to the caller
    that builds the manifest.

    The TTL is bounded by the job's own deadline plus the callback grace, so a
    credential cannot outlive the job it belongs to even if a TTL is
    misconfigured.
    """
    settings = settings or get_settings()
    now = now or _now()
    if ttl_seconds is None:
        ttl_seconds = (settings.job_timeout_minutes * 60
                       + settings.callback_grace_minutes * 60 + 900)
    expires_at = now + timedelta(seconds=max(60, int(ttl_seconds)))
    if job.deadline_at is not None:
        deadline_plus_grace = as_utc(job.deadline_at) + timedelta(
            minutes=settings.callback_grace_minutes, seconds=300)
        expires_at = min(expires_at, deadline_plus_grace)

    raw_token = f"mscan_{job.id}_{secrets.token_urlsafe(32)}"
    credential = ManualScanCredential(
        job_id=job.id,
        token_hash=hash_callback_token(raw_token),
        token_prefix=raw_token[:12],
        attempt=job.attempt if job.attempt else None,
        expires_at=expires_at,
    )
    session.add(credential)
    if commit:
        session.commit()
    return credential, raw_token


def resolve_callback_credential(session, raw_token):
    """Resolve a raw callback token to its credential row, or None.

    Only `manual_scan_credential` is consulted. A general `ApiToken` -- even one
    with the `import` scope -- cannot authenticate here: the runner gets a
    credential for its own job and nothing else.
    """
    if not raw_token:
        return None
    target = hash_callback_token(raw_token)
    credential = (session.query(ManualScanCredential)
                  .filter_by(token_hash=target)
                  .first())
    if credential is None:
        return None
    if not hmac.compare_digest(credential.token_hash, target):
        return None
    if not credential.is_usable():
        return None
    return credential


def revoke_credentials(session, job, *, now=None, commit=False):
    """Revoke every live credential of a job. Idempotent."""
    now = now or _now()
    revoked = 0
    for credential in job.credentials:
        if credential.revoked_at is None:
            credential.revoked_at = now
            revoked += 1
    if revoked and commit:
        session.commit()
    return revoked


# ---------------------------------------------------------------------------
# Enqueue
# ---------------------------------------------------------------------------
def build_task(session, job, scanner, *, settings=None, scope_paths=None):
    """Create the task row for one scanner (its image is filled in, pinned, at dispatch)."""
    settings = settings or get_settings()
    # The image a task runs is the runner image, pinned at dispatch (`agent_image` fails closed on an unpinned one);
    # a per-scanner catalog image, when an operator set one, is only recorded here.
    image = settings.image_for(scanner)
    digest = settings.image_digest_for(scanner)
    task = ManualScanTask(
        job_id=job.id,
        scanner=scanner,
        image=image or None,
        image_digest=digest or None,
        scope_paths=list(scope_paths if scope_paths is not None else job.scope_paths or []),
        # MS-07N: fixed here, from the job's frozen snapshot; the uploader's arguments are derived from these kinds.
        expected_report_kinds=list(job_report_kinds(scanner, getattr(job, 'config_snapshot', None), settings)),
        status=ManualScanTask.STATUS_PENDING,
        attempt=0,
    )
    session.add(task)
    return task


def enqueue_manual_scan(session, *, environment, scm, ref, commit_sha, scope_paths=None,
                        scope_snapshot=None, config_snapshot=None, scanners=None,
                        requested_by=None, settings=None, now=None, project_id=None,
                        scanner_scope_paths=None, audit_action=None,
                        audit_actor=None, audit_detail=None, definition_id=None,
                        definition_version=None, kind=JOB_KIND_REPOSITORY, target_url=None, target_host=None,
                        dast_api_document=None):
    """Create one queued scan job, or refuse.

    DAST-20-B: `kind` 'dast' is a scan of a web address (`target_url`, normalised, and its `target_host`), not of a
    repository: `ref` and `commit_sha` are None, the one scanner is a DAST scanner, and a second in-flight DAST job of the
    same host is refused (a policy limit, approximate like the queue depth; the Environment's slot stays the hard one).
    `dast_scan_service.prepare_and_enqueue_dast` is the caller.

    `definition_id` / `definition_version` (SCANCFG-01): the saved scan definition the job runs and its version, both
    NULL for a job without one (`manual_scan_scm_service.prepare_and_enqueue` freezes the options themselves into
    `config_snapshot`).

    Refusals, in order: the feature toggle, the queue depth, and -- the one
    that actually matters -- the Environment's active slot. The slot is taken
    with an INSERT against its primary key, so this is the single place that
    decides "one active job per Environment"; the queue-depth count above it is
    a policy limit and is allowed to be approximate.

    Raises :class:`ManualScanDisabled`, :class:`ManualScanConflict` or
    :class:`ScopeError`.
    """
    settings = settings or get_settings()
    now = now or _now()

    if not settings.enabled:
        raise ManualScanDisabled(
            N_('Manual scanning is disabled for this instance (MANUAL_SCAN_ENABLED).'))

    queued = (session.query(ManualScanJob)
              .filter(ManualScanJob.status == QUEUED)
              .count())
    if queued >= settings.queue_limit:
        raise ManualScanConflict(
            N_('The manual scan queue is full; try again once a queued scan starts.'))

    scope_paths = normalize_scope_paths(scope_paths)
    dast = kind == JOB_KIND_DAST
    if kind not in (JOB_KIND_REPOSITORY, JOB_KIND_DAST):
        raise ManualScanConflict(N_('Unknown scan job kind.'))
    if dast:
        if ref or commit_sha or scope_paths or not target_url or not target_host:
            raise ManualScanConflict(N_('A DAST scan has a web address and no repository, branch or scope.'))
    else:
        commit_sha = validate_commit_sha(commit_sha)
        ref = validate_ref(ref)

    from services.k8s_scan_job_service import DAST_SCANNERS
    # An enabled DAST scanner is never a default of a repository scan.
    scanners = list(scanners or [name for name in settings.scanners if name not in DAST_SCANNERS])
    if not scanners:
        raise ManualScanConflict(N_('No scanner is enabled for manual scans.'))
    if dast != any(scanner in DAST_SCANNERS for scanner in scanners) or (dast and len(scanners) != 1):
        raise ManualScanConflict(N_('A DAST scanner runs alone, from a saved DAST scan definition, and only in a DAST '
                                    'scan.'))
    if dast:
        in_flight = (session.query(ManualScanJob.id)
                     .filter(ManualScanJob.kind == JOB_KIND_DAST, ManualScanJob.target_host == target_host,
                             ManualScanJob.status.in_(IN_FLIGHT_STATUSES))
                     .first())
        if in_flight is not None:
            raise ManualScanConflict(N_('Another DAST scan of %(host)s is queued or running; one scan of a host runs at '
                                        'a time.'), host=target_host)
    for scanner in scanners:
        if scanner not in settings.scanners:
            raise ManualScanConflict(
                N_('Scanner %(scanner)r is not enabled for manual scans.'), scanner=scanner)
        if scanner == 'Dependency-Check' and not settings.build_sca_enabled:
            raise ManualScanConflict(
                N_('Build-required SCA is disabled until its sandbox is configured (MANUAL_SCAN_BUILD_SCA_ENABLED).'))
        if scanner == 'Trivy Image' and not settings.image_scan_enabled:
            raise ManualScanConflict(
                N_('Container image scanning is disabled by configuration.'))
    assert_scanner_data_allowed(settings, scanners, config_snapshot)
    # MS-GRYPE-01: Grype has no offline database source yet.
    assert_grype_database_available(settings, scanners, config_snapshot)
    # PROD-02-F2-4: and no Registry pack while an administrator has not turned them on.
    assert_semgrep_rules_allowed(settings, scanners, config_snapshot)
    # Manual scan 07-2: the build sandbox's image and registry profile, from the snapshot being frozen.
    assert_build_sandbox_allowed(settings, scanners, config_snapshot)

    resolved_project_id = project_id
    if resolved_project_id is None:
        resolved_project_id = environment_project_id(environment)

    from services.project_policy_service import ProjectPolicyService
    ProjectPolicyService.assert_scan_intake_allowed(
        session,
        project_id=resolved_project_id,
        environment_id=environment.id,
    )

    requested_by_id = getattr(requested_by, 'id', None)
    requested_by_actor_type = getattr(requested_by, 'actor_type', None)
    if not requested_by_actor_type:
        if str(requested_by_id or '').startswith('schedule:'):
            requested_by_actor_type = 'system'
        elif str(requested_by_id or '').startswith('api:'):
            requested_by_actor_type = 'api_token'
        elif requested_by_id is not None:
            requested_by_actor_type = 'human'

    job = ManualScanJob(
        environment_id=environment.id,
        project_id=resolved_project_id,
        requested_by_id=requested_by_id,
        requested_by_email=getattr(requested_by, 'email', None),
        requested_by_name=getattr(requested_by, 'name', None),
        requested_by_role=getattr(requested_by, 'role', None),
        requested_by_actor_type=requested_by_actor_type,
        requested_by_token_id=getattr(requested_by, 'api_token_id', None),
        requested_by_token_prefix=getattr(requested_by, 'api_token_prefix', None),
        scm_project_path=scm.get('project_path'),
        scm_host=scm.get('host'),
        scm_uri=scm.get('uri'),
        ref=ref,
        commit_sha=commit_sha,
        kind=kind,
        target_url=target_url if dast else None,
        target_host=target_host if dast else None,
        # DAST-20-E: the repository OpenAPI document of an API scan (None otherwise), in the same commit as the job.
        dast_api_document=dast_api_document if dast else None,
        scope_paths=scope_paths,
        scope_snapshot=scope_snapshot or {},
        config_snapshot=config_snapshot or {},
        definition_id=definition_id,
        definition_version=definition_version,
        status=QUEUED,
        generation=1,
        attempt=0,
        max_attempts=settings.max_attempts,
        queued_at=now,
        deadline_at=now + timedelta(minutes=settings.job_timeout_minutes),
        k8s_namespace=settings.namespace,
    )
    session.add(job)

    audit_entry = None
    try:
        session.flush()  # assigns job.id; the slot row needs it
        if not reserve_active_slot(session, environment.id, job_id=job.id,
                                   generation=job.generation):
            raise ManualScanConflict(
                N_('Another scan is already queued or running for this Environment.'))
        for scanner in scanners:
            build_task(session, job, scanner, settings=settings,
                       scope_paths=(scanner_scope_paths or {}).get(scanner, scope_paths))
        if audit_action:
            from utils.audit import log_action
            audit_entry = log_action(
                audit_action, target_type='manual_scan_job', target_id=str(job.id),
                detail=(audit_detail or
                        (f'DAST scan queued for environment {environment.id} of host {target_host}' if dast else
                         f'Manual scan queued for environment {environment.id} at {commit_sha[:12]}')),
                session=session, commit=False, actor=audit_actor,
            )
        session.commit()
    except Exception:
        session.rollback()
        raise
    if audit_entry is not None:
        from utils.audit import forward_audit
        forward_audit(audit_entry)
    return job


# ---------------------------------------------------------------------------
# Cancel
# ---------------------------------------------------------------------------
def cancel_manual_scan(session, job, *, actor=None, reason=None, now=None,
                       stop_callback=None):
    """Cancel a job. Returns True when it is cancelled as a result.

    Cancellation is recorded before it is acted on and callback credentials
    are revoked immediately.  A submitted runner keeps the Environment slot
    until ``stop_callback`` (or reconcile) confirms that its Kubernetes Job is
    gone; this prevents a failed delete from allowing a second scan to start
    beside repository code that is still running.

    A terminal job is never cancelled, and a late report cannot un-cancel one
    that was: an import that already committed is kept and stays visible on the
    job's page.
    """
    now = now or _now()
    if job.status in TERMINAL_STATUSES:
        return False

    job.cancel_requested_at = now
    job.cancel_reason = (reason or '').strip()[:2000] or None
    job.cancelled_by_email = getattr(actor, 'email', None) or 'unknown'

    # Revoke delivery authority immediately, but do not free the Environment's
    # slot while a submitted pod may still be running. Otherwise a failed K8s
    # delete lets a second scan start beside the first one. The route callback
    # (or reconcile) confirms the Job is gone before the terminal transition.
    revoke_credentials(session, job, now=now)
    session.commit()

    if runner_holds(job):
        # RUNNER-01 plan 4.8: a runner holds the job. Its next job call is answered `Job-Status: canceling`; the job
        # becomes `cancelled`, and the Environment's slot is freed, only when the runner confirms it stopped (or its
        # lease runs out): the reconcile pass decides that, never this request. The cluster is not asked.
        return True
    submitted = bool(job.k8s_job_name or job.k8s_submitted_at)
    stopped = not submitted
    if stop_callback is not None:
        try:
            stopped = bool(stop_callback(job))
        except Exception as exc:  # reconcile retries; keep slot and intent
            logger.warning('Manual scan job %s: stopping the runner failed: %s',
                           job.id, exc)
            stopped = False

    cancelled = False
    if stopped:
        cancelled = advance_to(session, job, CANCELLED, now=now)
    if cancelled:
        for task in job.tasks:
            if not task_is_finished(task):
                task.status = ManualScanTask.STATUS_CANCELLED
                task.finished_at = now
        session.commit()
    # True means the cancellation request was accepted. It can remain in
    # progress while Kubernetes termination is being confirmed.
    return True


# ---------------------------------------------------------------------------
# Queries used by the routes and the runner
# ---------------------------------------------------------------------------
def job_query(session, *, environment_ids=None, statuses=None, project_ids=None,
              limit=None, order='newest'):
    query = session.query(ManualScanJob)
    if environment_ids is not None:
        if not environment_ids:
            return []
        query = query.filter(ManualScanJob.environment_id.in_(list(environment_ids)))
    if project_ids is not None:
        if not project_ids:
            return []
        query = query.filter(ManualScanJob.project_id.in_(list(project_ids)))
    if statuses:
        query = query.filter(ManualScanJob.status.in_(list(statuses)))
    query = query.order_by(ManualScanJob.id.asc() if order == 'oldest'
                           else ManualScanJob.id.desc())
    if limit:
        query = query.limit(limit)
    return query.all()


def active_job_for_environment(session, environment_id):
    """The Environment's current active job, if any."""
    return (session.query(ManualScanJob)
            .filter(ManualScanJob.environment_id == environment_id,
                    ManualScanJob.status.in_(ACTIVE_STATUSES))
            .order_by(ManualScanJob.id.desc())
            .first())


def runner_attempt(job) -> bool:
    """RUNNER-01: whether the job's current attempt was handed to a pull runner (plan 3.2) rather than submitted as a
    Kubernetes Job. A job that went both ways over its attempts (the dispatch mode changed in between) counts by the
    later hand-over. Nothing about the runner's liveness: `runner_holds` adds the status."""
    leased = getattr(job, 'runner_leased_at', None)
    if leased is None:
        return False
    submitted = job.k8s_submitted_at
    return submitted is None or as_utc(leased) >= as_utc(submitted)


def handed_over_at(job):
    """When the job's current attempt was handed over for execution: the lease to a runner (`runner_leased_at`) or the
    Kubernetes Job's submission (`k8s_submitted_at`); None while it never was. The one reader of "was it handed over"
    for both paths (RUNNER-01 plan 3.2)."""
    return job.runner_leased_at if runner_attempt(job) else job.k8s_submitted_at


def runner_holds(job) -> bool:
    """A runner holds the job now: its current attempt was leased and the job is in flight (dispatching, running or
    importing). A queued or parked job is not held, whatever its last runner said."""
    return runner_attempt(job) and job.status in (DISPATCHING, RUNNING, IMPORTING)


def expired_deadline(job, now=None):
    deadline = as_utc(job.deadline_at)
    if deadline is None:
        return False
    return (now or _now()) > deadline


def grace_expired(job, settings=None, now=None):
    """True once the deadline plus the callback grace has passed.

    A pod can finish successfully and its report still be in flight; failing
    the job at the deadline alone would throw away a scan that worked. The
    grace window is what lets that case survive.
    """
    deadline = as_utc(job.deadline_at)
    if deadline is None:
        return False
    settings = settings or get_settings()
    return (now or _now()) > deadline + timedelta(minutes=settings.callback_grace_minutes)


def report_for_delivery(session, task, attempt, report_kind):
    """The receipt already recorded for this delivery, if any."""
    return (session.query(ManualScanReport)
            .filter_by(task_id=task.id, attempt=attempt, report_kind=report_kind)
            .first())


def job_summary(job, settings=None):
    """Presentation-ready view of a job, used by the templates and the API."""
    settings = settings or get_settings()
    tasks = sorted(job.tasks, key=lambda t: t.scanner or '')
    delivered = [t for t in tasks if t.status == ManualScanTask.STATUS_SUCCEEDED]
    failed = [t for t in tasks if t.status in ManualScanTask.FAILURE_STATUSES]
    pending = [t for t in tasks if not task_is_finished(t)]
    # Older dispatch failures could terminalize the job before marking its
    # pending tasks. Present those tasks as failed rather than leaving a
    # terminal scan looking indefinitely pending; new failures are normalized
    # at dispatch time in scan_runner_service._fail().
    if job.status in TERMINAL_STATUSES and pending:
        failed = failed + pending
        pending = []
    # What is actually missing, and therefore what partial_success means for
    # this job. A job is never reported as a clean success just because nothing
    # crashed loudly.
    missing = [] if pending else [t.scanner for t in failed]
    if job.status == QUEUED:
        stage = 'queued'; stage_label = gettext('Queued'); stage_progress = 5
    elif job.status == DISPATCHING:
        stage = 'dispatching'; stage_label = gettext('Starting runner'); stage_progress = 15
    elif job.status == RUNNING:
        stage = 'scanning'; stage_progress = 45
        stage_label = (gettext('Scanning web address') if getattr(job, 'kind', None) == JOB_KIND_DAST
                       else gettext('Scanning repository'))
    elif job.status == IMPORTING:
        stage = 'importing'; stage_label = gettext('Importing reports'); stage_progress = 80
    elif job.status in (SUCCEEDED, PARTIAL_SUCCESS):
        stage = 'complete'; stage_label = gettext('Complete'); stage_progress = 100
    else:
        stage = 'failed'; stage_label = str(STATUS_LABELS.get(job.status, job.status)); stage_progress = 100
    if tasks and job.status == RUNNING and all(t.status in (
            ManualScanTask.STATUS_IMPORTING, ManualScanTask.STATUS_SUCCEEDED,
            *ManualScanTask.FAILURE_STATUSES) for t in tasks):
        stage = 'uploading'; stage_label = gettext('Uploading reports'); stage_progress = 65
    return {
        'id': job.id,
        'status': job.status,
        'status_label': str(STATUS_LABELS.get(job.status, job.status)),
        'status_tone': STATUS_TONES.get(job.status, 'default'),
        'environment_id': job.environment_id,
        'project_id': job.project_id,
        'ref': job.ref,
        'commit_sha': job.commit_sha,
        'short_sha': (job.commit_sha or '')[:12],
        'scope_paths': list(job.scope_paths or []),
        'attempt': job.attempt,
        'max_attempts': job.max_attempts,
        'scanners': [t.scanner for t in tasks],
        'delivered': [t.scanner for t in delivered],
        'failed': [t.scanner for t in failed],
        'pending': [t.scanner for t in pending],
        'missing_scanners': missing,
        'report_count': len(job.reports),
        'import_ids': [r.result_test_import_id for r in job.reports
                       if r.result_test_import_id],
        'requested_by': job.requested_by_name or job.requested_by_email,
        'trigger_source': ('API' if (job.requested_by_id or '').startswith('api:')
                           else 'Schedule' if (job.requested_by_id or '').startswith('schedule:')
                           else 'UI'),
        'queued_at': job.queued_at,
        'started_at': job.started_at,
        'finished_at': job.finished_at,
        'deadline_at': job.deadline_at,
        'cancel_requested_at': job.cancel_requested_at,
        'error': job.error,
        'is_active': job.is_active,
        'is_terminal': job.is_terminal,
        'scope_snapshot': job.scope_snapshot or {},
        'config_snapshot': job.config_snapshot or {},
        'stage': stage,
        'stage_label': stage_label,
        'stage_progress': stage_progress,
        'stage_reason': job.error,
        'attempts': sorted({
            int(value) for value in [job.attempt] +
            [report.attempt for report in job.reports]
            if value is not None
        }),
    }
