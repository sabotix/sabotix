"""SCANCFG-01: saved scan definitions of a Project (phase 1: model, catalogue, validators, writes).

A scan definition is a named scan configuration a Project keeps ("gitleaks-strict", "semgrep-go"): one scanner, its
typed options, an argv token list of extra arguments and an in-repo scope, optionally bound to one Environment. Manual
runs, schedules and CI triggers will use the same definition (phases 2 and 5); this module is the only writer.

The rules this module holds (plan: internal plan SCANCFG-01, assessment section 3):

- **Who writes (K3):** the Project's maintainer or owner, an admin or a sec_admin: the same rule that governs starting
  and scheduling a manual scan (`routes/manual_scans.MAINTAINER_LEVELS`). A developer or a viewer is refused.
- **Typed options:** `SCANNER_OPTION_CATALOG`, scanner -> option -> `OptionSpec`. Every option says how it reaches the
  scanner's argv (`argv`) and the `config_snapshot` key the argv builder reads (`snapshot_key`); `apply_definition`
  writes those keys. A definition's value replaces the installation's setting, it is never merged with it.
- **Extra arguments (K4):** `assert_extra_args_allowed`, one validator for saving now and for dispatch later. A JSON
  list of tokens, never a shell string; at most `EXTRA_ARGS_MAX_TOKENS` tokens of at most `EXTRA_ARG_MAX_LENGTH`
  characters from `_EXTRA_ARG_CHARSET`, each through `name_safety.problem()`; every flag on the scanner's allow-list
  (`EXTRA_ARG_ALLOWLIST`), never one of its protected flags (`protected_flags`); a flag's value typed; no positional
  token (it would become a scan target); no address (`://`); an absolute path only under `/workspace/src`.
- **History and audit (K5: no approval gate, audit always):** every change bumps `version`, writes one append-only
  `ScanDefinitionRevision` and commits together with its audit row (`commit_audited_transaction`). The audit detail
  names what changed; option values have passed `name_safety`, so no value shaped like a secret is stored or logged.

Phase 2 (the run path): `manual_scan_scm_service.prepare_and_enqueue(definition=...)` freezes a definition into a
job's `config_snapshot` (`apply_definition`) and records `definition_id`/`definition_version` on the job; the argv
builders (`k8s_scan_job_service`) read the snapshot keys and append the extra arguments through `extra_args_argv`, which
validates them a second time; a schedule may name a definition (`scan_schedule.definition_id`); `run_summary` is what
a run from a definition says about itself in the import's scan metadata. Phase 5 (the API): `find_for_api` resolves
the `definition` of `POST /api/v3/scans/` (a name or an id, inside the Environment's Project only) and `list_for_api`
is `GET /api/v3/scans/definitions/`.

SCANCFG-02 (product templates, plan internal plan SCANCFG-02): a row owned by a Product
(`product_type_id`) is a template every Project of that Product inherits by name. **Resolution (run, schedule, CI
alike, `resolve_by_name`):** the Project's live row of that name, turned on or off, if it has one (an override, or, off,
an opt-out); otherwise the Product's live template of that name; otherwise nothing. `effective_definitions` is that
rule for every name of a Project. Templates are written by the Product's maintainer or owner, an admin or a sec_admin
(`can_manage_template`); a job from a template records `definition_source` = `product` (`apply_definition`,
`run_summary`).
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from models.manual_scan import ScanDefinition, ScanDefinitionRevision
from services import manual_scan_service as ms
from services import name_safety
from utils.errors import N_

#: The cloned repository inside the runner (`k8s_scan_job_service.SOURCE_PATH`; not imported, so the job service can
#: import this module at dispatch without a cycle; a test pins the two together).
WORKSPACE_SOURCE = '/workspace/src'
#: Project access levels that may write definitions (K3): `routes/manual_scans.MAINTAINER_LEVELS`, pinned by a test.
DEFINITION_WRITE_LEVELS = ('maintainer', 'owner')
#: Roles that may write every Project's definitions, as `routes/manual_scans._access_level` reads them.
STAFF_ROLES = ('admin', 'sec_admin')

NAME_MAX_LENGTH = 80
#: A definition's name is how CI names it (phase 5: `definition=<name>`), so it stays a slug.
_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')
LIST_MAX_ITEMS = 50
ITEM_MAX_LENGTH = 200
EXTRA_ARGS_MAX_TOKENS = 16
EXTRA_ARG_MAX_LENGTH = 200
TRIVY_TIMEOUT_MAX_MINUTES = 180
CHANGE_SUMMARY_MAX_LENGTH = 2000

_EXTRA_ARG_CHARSET = re.compile(r'^[A-Za-z0-9._/:=,@+*%-]+$')
#: A directory name (Gitleaks' `exclude_paths`, the CI template's own character set).
_DIR_NAME = re.compile(r'^[A-Za-z0-9._-]+$')
#: A file name glob (Gitleaks' `exclude_files`, the CI template's own character set).
_FILE_GLOB = re.compile(r'^[A-Za-z0-9._*-]+$')
#: A repository-relative path glob (Semgrep `--exclude`, `--include`; Trivy `--skip-dirs`, `--skip-files`).
_PATH_GLOB = re.compile(r'^[A-Za-z0-9._*/-]+$')
_PATH = re.compile(r'^[A-Za-z0-9._/-]+$')
_RULE_ID = re.compile(r'^[A-Za-z0-9._-]+$')
#: DAST-20-A: a ZAP definition's service name, and its stream title (`DAST <name>`, written once at creation).
_ZAP_SERVICE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
_ZAP_STREAM_TITLE = re.compile(r'^DAST [A-Za-z0-9][A-Za-z0-9._-]{0,79}$')
#: DAST-20-E: an API document's repository path (relative, a .json, .yaml or .yml file; `dast_api_spec.REPOSITORY_PATH`
#: checks the segments) and the branch or tag it is read at (`manual_scan_service.validate_ref` checks it again).
_ZAP_API_PATH = re.compile(r'^[A-Za-z0-9._/-]{1,512}$')
_ZAP_API_REF = re.compile(r'^[A-Za-z0-9._/-]{1,255}$')

TRIVY_SEVERITIES = ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
SEMGREP_SEVERITIES = ('INFO', 'WARNING', 'ERROR')

ACTION_CREATED = 'created'
ACTION_UPDATED = 'updated'
ACTION_DISABLED = 'disabled'
ACTION_ENABLED = 'enabled'
ACTION_DELETED = 'deleted'
AUDIT_ACTIONS = {action: f'scan_definition_{action}' for action in (
    ACTION_CREATED, ACTION_UPDATED, ACTION_DISABLED, ACTION_ENABLED, ACTION_DELETED)}


#: DAST-20-A: the scanner of a DAST scan definition (the runner's name; the import type stays `ZAP Scan`).
ZAP = 'ZAP'
#: Scanners whose definitions are saved whatever the deployment, but run only once the deployment is configured for
#: them. DAST-20-A saved ZAP definitions without a job; DAST-20-B gave ZAP its job, which runs only while the deployment
#: has the pinned ZAP image and ZAP is an enabled scanner (`dast_scan_service.runs_now`). Until then `assert_runs_now`
#: refuses a run where it starts. A ZAP definition is never offered by the repository part of Run scan: it runs from
#: the "Web address (DAST)" page of Run scan (`routes/manual_scans.run_dast_form`), from CI (`definition=` on
#: `POST /api/v3/scans/`, DAST-20-C) and from a schedule (DAST-20-C), all through `dast_scan_service`.
DEFINITION_ONLY_SCANNERS = (ZAP,)
#: A ZAP definition's stream title is `DAST <name>` (owner decision, plan 1.1).
STREAM_TITLE_PREFIX = 'DAST '
#: The keys the service writes into a ZAP definition's options after an explicit confirmation of active mode
#: (who, when and for which host); a form or an API call can never send them.
ZAP_CONFIRMATION_KEYS = ('active_confirmed_by', 'active_confirmed_at', 'active_confirmed_host')


class ScanDefinitionError(ms.ManualScanError):
    """A definition or one of its values is refused."""
    http_status = 422


class ScanDefinitionForbidden(ms.ManualScanError):
    http_status = 403


class ScanDefinitionNotFound(ms.ManualScanError):
    http_status = 404


class ScanDefinitionConflict(ms.ManualScanError):
    http_status = 409


# ---------------------------------------------------------------------------------------------------------------------
# The option catalogue
# ---------------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class OptionSpec:
    """One typed option of one scanner.

    `kind`: bool, int (`minimum`..`maximum`), enum (`choices`), enum_set (a non-empty subset of `choices`), list (of
    strings matching `pattern`, at most `max_items`), paths (`manual_scan_service.normalize_scope_paths`),
    semgrep_rulesets (`manual_scan_service.normalize_semgrep_rulesets`), url (DAST-20-A: a scan target address,
    `dast_target.parse_target`, stored normalised) or text (one string matching `pattern`, at most `maximum`
    characters). `argv` says how the value reaches the
    scanner's command line; `snapshot_key` is the `config_snapshot` key the argv builder reads, and `encode` how
    `apply_definition` writes it there (value, csv, minutes or at_or_above). `flags` are the argv flags the option
    owns: they are protected in extra arguments, so a value has one source.
    """
    kind: str
    argv: str
    snapshot_key: str
    encode: str = 'value'
    flags: tuple = ()
    choices: tuple = ()
    pattern: re.Pattern | None = None
    minimum: int | None = None
    maximum: int | None = None
    max_items: int = LIST_MAX_ITEMS
    default: object = None


_TRIVY_COMMON = {
    'severity': OptionSpec(
        'enum_set', argv='--severity <A,B>', snapshot_key='trivy_severity', encode='csv',
        flags=('--severity',), choices=TRIVY_SEVERITIES),
    'ignore_unfixed': OptionSpec(
        'bool', argv='--ignore-unfixed', snapshot_key='trivy_ignore_unfixed', flags=('--ignore-unfixed',)),
    # The argv builder already writes `--timeout` from the snapshot's `trivy_timeout` (MANUAL_SCAN_TRIVY_TIMEOUT).
    'timeout_minutes': OptionSpec(
        'int', argv='--timeout <n>m', snapshot_key='trivy_timeout', encode='minutes', flags=('--timeout',),
        minimum=1, maximum=TRIVY_TIMEOUT_MAX_MINUTES),
}

#: Scanner (its `SCANNER_ARGV_BUILDERS` name) -> option -> spec. Every `snapshot_key` is read by an argv builder
#: (`k8s_scan_job_service`): Semgrep's `semgrep_ruleset`, `semgrep_exclude`, `semgrep_exclude_rules` and
#: `semgrep_severity`; Trivy's `trivy_skip_dirs`, `trivy_severity`, `trivy_ignore_unfixed` and `trivy_timeout`;
#: Gitleaks' `gitleaks_exclude_paths` / `gitleaks_exclude_files` (run-scanner's exclusion flags) and
#: `gitleaks_honor_repo_config` (False: run-scanner's `--gitleaks-no-repo-config`). A scanner is accepted only while
#: `scanner_is_supported` names it (Gitleaks since phase 3). OSV-Scanner, Syft and Dependency-Check have no typed
#: options in v1.
SCANNER_OPTION_CATALOG = {
    'Semgrep': {
        'rulesets': OptionSpec(
            'semgrep_rulesets', argv='--config <ruleset> per ruleset', snapshot_key='semgrep_ruleset',
            encode='csv', flags=('--config',)),
        'exclude': OptionSpec(
            'list', argv='--exclude <glob> per glob', snapshot_key='semgrep_exclude', encode='csv',
            flags=('--exclude',), pattern=_PATH_GLOB),
        'exclude_rules': OptionSpec(
            'list', argv='--exclude-rule <rule id> per rule', snapshot_key='semgrep_exclude_rules', encode='csv',
            flags=('--exclude-rule',), pattern=_RULE_ID),
        'severity_min': OptionSpec(
            'enum', argv='--severity <level> for the level and every one above it', snapshot_key='semgrep_severity',
            encode='at_or_above', flags=('--severity',), choices=SEMGREP_SEVERITIES),
    },
    'Trivy': {
        # RUNSCAN-07: `--skip-dirs` is intentionally NOT owned in `flags` here; it is on `EXTRA_ARG_ALLOWLIST['Trivy']`
        # so a definition can override `k8s_scan_job_service.TRIVY_DEFAULT_SKIP_DIRS` with glob patterns. Typed
        # `skip_dirs` still appends `/workspace/src/<path>` exclusions, and `_trivy_argv` always keeps `/workspace/.reports`.
        'skip_dirs': OptionSpec(
            'paths', argv='--skip-dirs /workspace/src/<path> per path', snapshot_key='trivy_skip_dirs'),
        **_TRIVY_COMMON,
    },
    'Trivy Image': {
        **_TRIVY_COMMON,
        # MS-07C-SEL K3: the registry login the run uses (a container image registry profile id, or "none"). Not an
        # argument and not a snapshot key of its own: the run passes it to `image_registry_snapshot` as its choice,
        # which freezes `image_registry_profile` / `_id` / `_host` (`apply_definition` writes nothing for it).
        'registry_login': OptionSpec(
            'registry_login', argv='the registry login of the image pull (a Docker config.json, not an argument)',
            snapshot_key='image_registry_choice'),
    },
    'Gitleaks': {
        'exclude_paths': OptionSpec(
            'list', argv='a path allowlist entry in the generated config (directory name)',
            snapshot_key='gitleaks_exclude_paths', pattern=_DIR_NAME),
        'exclude_files': OptionSpec(
            'list', argv='a path allowlist entry in the generated config (file name glob)',
            snapshot_key='gitleaks_exclude_files', pattern=_FILE_GLOB),
        # An empty exclude list is "unset" (the CI template's defaults apply), so "no default exclusions" is its own
        # option: `apply_definition` then freezes `[]` for each list the definition does not fill itself, which
        # the runner reads as "no exclusions" (phase 3).
        'no_default_excludes': OptionSpec(
            'bool', argv='the generated config leaves out the default exclusions',
            snapshot_key='gitleaks_no_default_excludes'),
        'honor_repo_config': OptionSpec(
            'bool', argv="the generated config extends the repository's .gitleaks.toml",
            snapshot_key='gitleaks_honor_repo_config', default=True),
    },
    # DAST-20-A (plan 1.1): a platform-run DAST scan of one saved target. Saved only for now (`DEFINITION_ONLY_SCANNERS`):
    # part B reads these snapshot keys in `_zap_argv`. `-t` and `-m` are the argv flags the options own, so they are
    # protected in extra arguments; `mode` picks the script (zap-baseline.py or zap-full-scan.py), `service` and
    # `stream_title` name the stream the findings land in.
    'ZAP': {
        'target_url': OptionSpec(
            'url', argv='-t <url>', snapshot_key='zap_target_url', flags=('-t',)),
        'spider_minutes': OptionSpec(
            'int', argv='-m <n>', snapshot_key='zap_spider_minutes', flags=('-m',), minimum=1, maximum=30, default=5),
        'mode': OptionSpec(
            'enum', argv='zap-baseline.py (passive) or zap-full-scan.py (active), not an argument',
            snapshot_key='zap_mode', choices=('passive', 'active'), default='passive'),
        'service': OptionSpec(
            'text', argv='the stream service name, not an argument', snapshot_key='zap_service',
            pattern=_ZAP_SERVICE, maximum=64, default='web'),
        'stream_title': OptionSpec(
            'text', argv='the stream title, not an argument', snapshot_key='zap_stream_title',
            pattern=_ZAP_STREAM_TITLE, maximum=len(STREAM_TITLE_PREFIX) + NAME_MAX_LENGTH),
        # DAST-20-D (plan 3): the scan login (an `n_dast_login` id of the Project's Product, for the target's own host).
        # Not an argument: the dispatcher writes the login into the attempt's Secret, mounted into `scanner-zap` only,
        # and the runner sets the token through ZAP's API from the hook.
        'login': OptionSpec(
            'dast_login', argv="the scan login (a Secret file in scanner-zap and ZAP's replacer rule, not an argument)",
            snapshot_key='dast_login_id'),
        # An address on the target's own origin the runner asks once with the token before ZAP starts: 2xx is
        # "authenticated: yes", anything else is exit 78. Only with a login.
        'auth_check_url': OptionSpec(
            'url', argv='run-scanner --zap-auth-check=<url>, asked once with the token before ZAP starts',
            snapshot_key='zap_auth_check_url'),
        # DAST-20-E (plan 4): an API scan from an OpenAPI document (`zap-api-scan.py -f openapi`) instead of the
        # baseline. `api_source` says where the document is: an address on the target (`api_spec_url`, fetched by
        # run-scanner in the job) or a file of the Project's repository (`api_spec_path` at `api_spec_ref`, read by the
        # application when the run is queued and mounted into scanner-zap as a ConfigMap). `api_writes` lets ZAP send the
        # document's operations beyond GET, HEAD and OPTIONS; like active mode it needs the confirmation and the host
        # row's `active_allowed` (`dast_api_spec.writes_requested`).
        'api_source': OptionSpec(
            'enum', argv='zap-api-scan.py -t <document> -f openapi -O <target origin> instead of the baseline',
            snapshot_key='zap_api_source', choices=('none', 'url', 'repository'), default='none'),
        'api_spec_url': OptionSpec(
            'url', argv='zap-api-scan.py -t <url>, fetched by run-scanner on the target', snapshot_key='zap_api_spec_url'),
        'api_spec_path': OptionSpec(
            'text', argv='zap-api-scan.py -t <the ConfigMap file>, read from the repository when the run is queued',
            snapshot_key='zap_api_spec_path', pattern=_ZAP_API_PATH, maximum=512),
        'api_spec_ref': OptionSpec(
            'text', argv='the branch or tag the repository file is read at, not an argument',
            snapshot_key='zap_api_spec_ref', pattern=_ZAP_API_REF, maximum=255),
        'api_writes': OptionSpec(
            'bool', argv="run-scanner --zap-api-writes: the whole document is sent (else its operations beyond GET are removed)",
            snapshot_key='zap_api_writes'),
    },
}


@dataclass(frozen=True)
class ArgSpec:
    """An allowed extra-argument flag: bool (no value) or the kind of its value (int `minimum`..`maximum`, enum,
    enum_list of `choices`, path, glob, rule_id)."""
    kind: str
    choices: tuple = ()
    minimum: int | None = None
    maximum: int | None = None


#: Flags a definition's extra arguments may carry, per scanner (K4: an allow-list; anything else is refused, so a
#: scanner upgrade that brings a dangerous flag brings nothing until it is listed here). Review this list in every
#: scanner version bump.
EXTRA_ARG_ALLOWLIST = {
    'Trivy': {
        # RUNSCAN-07 (K5 a): replaces `k8s_scan_job_service.TRIVY_DEFAULT_SKIP_DIRS` on filesystem scans while keeping
        # `--skip-dirs /workspace/.reports`; validated with the same glob/path checks as `--skip-files` (no `..`, no
        # absolute path outside `/workspace/src`, joined as `--skip-dirs=<value>` by `extra_args_argv`).
        '--skip-dirs': ArgSpec('glob'),
        '--skip-files': ArgSpec('glob'),
        '--ignorefile': ArgSpec('path'),
        '--include-dev-deps': ArgSpec('bool'),
        '--pkg-types': ArgSpec('enum_list', choices=('os', 'library')),
        '--detection-priority': ArgSpec('enum', choices=('precise', 'comprehensive')),
        '--parallel': ArgSpec('int', minimum=0, maximum=8),
    },
    'Trivy Image': {
        '--ignorefile': ArgSpec('path'),
        '--pkg-types': ArgSpec('enum_list', choices=('os', 'library')),
        '--detection-priority': ArgSpec('enum', choices=('precise', 'comprehensive')),
    },
    'Semgrep': {
        '--include': ArgSpec('glob'),
        '--max-target-bytes': ArgSpec('int', minimum=0, maximum=100_000_000),
        '--timeout': ArgSpec('int', minimum=0, maximum=3600),
        '--timeout-threshold': ArgSpec('int', minimum=0, maximum=100),
        '--max-memory': ArgSpec('int', minimum=0, maximum=65536),
        '--jobs': ArgSpec('int', minimum=1, maximum=8),
        '--scan-unknown-extensions': ArgSpec('bool'),
        '--skip-unknown-extensions': ArgSpec('bool'),
    },
    'Gitleaks': {
        '--max-target-megabytes': ArgSpec('int', minimum=1, maximum=1000),
        '--max-decode-depth': ArgSpec('int', minimum=0, maximum=10),
        '--enable-rule': ArgSpec('rule_id'),
        '--ignore-gitleaks-allow': ArgSpec('bool'),
    },
    # DAST-20-A: nothing a person types reaches ZAP's command line or its `-config` (plan 1.1); an empty list is "none
    # allowed", so every flag is refused, the protected ones with their own sentence.
    'ZAP': {},
    # MS-GRYPE-01 (K5 a): nothing a person types reaches Grype's command line, like ZAP; the argument list is fixed
    # (`k8s_scan_job_service._grype_argv`). An empty list is "none allowed".
    'Grype': {},
}

_TRIVY_PROTECTED = (
    # written by the argv builders (`_trivy_argv`, `_trivy_image_argv`, `_trivy_database_flags`); `--skip-dirs` is
    # deliberately open on filesystem `Trivy` (RUNSCAN-07, in `EXTRA_ARG_ALLOWLIST['Trivy']`) and kept protected on
    # `Trivy Image` below.
    '--format', '--output', '--scanners', '--no-progress', '--list-all-pkgs', '--config', '--timeout',
    '--cache-dir', '--skip-db-update', '--skip-java-db-update', '--offline-scan', '--db-repository',
    '--java-db-repository', '--skip-version-check', '--disable-telemetry',
    # exit code and output
    '--exit-code', '--exit-on-eol', '--quiet', '--template', '--report', '--dependency-tree', '--debug', '--trace',
    '--trace-http',
    # network, servers and credentials
    '--server', '--token', '--token-header', '--custom-headers', '--username', '--password', '--password-stdin',
    '--registry-token', '--insecure', '--cacert', '--image-src', '--docker-host', '--podman-host', '--cache-backend',
    '--redis-ca', '--redis-cert', '--redis-key', '--redis-tls', '--vex', '--sbom-sources', '--rekor-url',
    '--checks-bundle-repository', '--download-db-only', '--download-java-db-only', '--reset', '--clear-cache',
    # policies and modules run code or read files outside the scan
    '--ignore-policy', '--config-policy', '--config-data', '--policy', '--module-dir', '--secret-config',
    '--compliance', '--generate-default-config',
)

#: Flags an extra argument may never carry, per scanner: what the argv builder writes itself, output, configuration,
#: network, credential and exit-code flags, what the runner relies on, and the flags a typed option owns
#: (`protected_flags` adds those). A protected flag is refused before the allow-list is read.
PROTECTED_FLAGS = {
    'Trivy': _TRIVY_PROTECTED,
    'Trivy Image': _TRIVY_PROTECTED + ('--skip-dirs',),
    'Semgrep': (
        # written by `_semgrep_argv`
        '--sarif', '--output', '--no-git-ignore', '--disable-version-check', '--metrics', '--config', '--exclude',
        '--exclude-rule',
        # output formats and exit code
        '--json', '--json-output', '--sarif-output', '--text', '--text-output', '--emacs', '--emacs-output', '--vim',
        '--vim-output', '--junit-xml', '--junit-xml-output', '--gitlab-sast', '--gitlab-sast-output',
        '--gitlab-secrets', '--gitlab-secrets-output', '--error', '--exit-code', '--quiet', '--verbose', '--debug',
        '--dryrun', '--autofix', '--test',
        # network, the platform and secrets validation
        '--pro', '--pro-languages', '--pro-intrafile', '--pro-path-sensitive', '--baseline-commit', '--secrets',
        '--allow-untrusted-validators', '--historical-secrets', '--enable-version-check', '--trace',
        '--trace-endpoint', '--use-git-ignore',
    ),
    'Gitleaks': (
        '--report-path', '--report-format', '--report-template', '--config', '--exit-code', '--log-opts', '--source',
        '--redact', '--baseline-path', '--gitleaks-ignore-path', '--verbose', '--log-level', '--diagnostics',
        '--diagnostics-dir', '--follow-symlinks',
    ),
    # MS-GRYPE-01: the flags of Grype v0.122.1's root command (`cmd/grype/cli/options/grype.go`) and its global ones, plus the
    # database, network and registry settings that v0.122.1 reads only from the environment or a configuration file: they
    # are listed as flags too, so a later release that adds a flag for one of them stays refused. Output and exit code
    # (`--output`, `--file`, `--template`, `--fail-on`), configuration (`--config`), the source (`--from`, `--platform`,
    # `--scope`, `--name`), and every filter, which would close findings on reimport that the scan merely left out
    # (`--only-fixed`, `--only-notfixed`, `--ignore-states`, `--by-cve`, `--add-cpes-if-none`, `--distro`,
    # `--show-suppressed`, `--vex`).
    'Grype': (
        '--output', '-o', '--file', '--template', '-t', '--sort-by', '--fail-on', '-f', '--config', '-c', '--exclude',
        '--only-fixed', '--only-notfixed', '--ignore-states', '--by-cve', '--add-cpes-if-none', '--distro',
        '--platform', '--from', '--scope', '-s', '--name', '--show-suppressed', '--vex',
        '--verbose', '-v', '--quiet', '-q', '--version', '--help', '-h', '--profile',
        # database and network
        '--db-cache-dir', '--db-auto-update', '--db-update-url', '--db-ca-cert', '--db-validate-age',
        '--db-max-allowed-built-age', '--db-require-update-check', '--db-validate-by-hash-on-start',
        '--db-update-available-timeout', '--db-update-download-timeout', '--check-for-app-update',
        '--registry-insecure-skip-tls-verify', '--registry-insecure-use-http', '--registry-auth-authority',
        '--registry-auth-username', '--registry-auth-password', '--registry-auth-token', '--registry-auth-tls-cert',
        '--registry-auth-tls-key', '--registry-ca-cert',
    ),
    # DAST-20-A: zap-baseline.py / zap-full-scan.py options (the short ones are refused as short flags anyway; they are
    # listed so a later allow-list entry cannot re-open them). `-z` is raw ZAP configuration, `--hook` runs code.
    'ZAP': (
        '-t', '-m', '-T', '-r', '-w', '-x', '-J', '-c', '-u', '-g', '-z', '-I', '-j', '-a', '-d', '-D', '-i', '-l',
        '-n', '-p', '-P', '-s', '-U', '--hook', '--auto', '--autooff', '-config', '--config',
        # DAST-20-E: zap-api-scan.py's format, host override and safe mode, and its GraphQL schema.
        '-f', '-O', '-S', '--schema',
    ),
}


def protected_flags(scanner) -> frozenset:
    """The flags an extra argument of `scanner` may never carry: `PROTECTED_FLAGS` and the flags its typed options
    own."""
    owned = {flag for spec in SCANNER_OPTION_CATALOG.get(scanner, {}).values() for flag in spec.flags}
    return frozenset(PROTECTED_FLAGS.get(scanner, ())) | owned


# ---------------------------------------------------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------------------------------------------------

def _safety_refusal(kind, position=None, option=None, name=False):
    """The refusal for a value `name_safety.problem()` found a problem in. One whole sentence per (where, kind): a
    phrase passed as a value would reach the page untranslated (`LocalizedError.user_message` translates the msgid
    only)."""
    if name:
        return ScanDefinitionError({
            'control': N_('A scan definition name may not hold a line break or another control character.'),
            'invisible': N_('A scan definition name may not hold an invisible or direction-changing character.'),
            'secret': N_('A scan definition name may not hold something shaped like a secret.'),
        }[kind])
    if option is not None:
        return ScanDefinitionError({
            'control': N_('A value of %(option)s holds a line break or another control character.'),
            'invisible': N_('A value of %(option)s holds an invisible or direction-changing character.'),
            'secret': N_('A value of %(option)s holds something shaped like a secret.'),
        }[kind], option=option)
    return ScanDefinitionError({
        'control': N_('Extra argument %(position)s holds a line break or another control character.'),
        'invisible': N_('Extra argument %(position)s holds an invisible or direction-changing character.'),
        'secret': N_('Extra argument %(position)s holds something shaped like a secret.'),
    }[kind], position=position)


def _absolute_path_problem(text) -> bool:
    """True when `text` names an absolute path outside the repository or walks up with `..`. Checked on each part of a
    token split at `=` and `,` (`--flag=/a,/b`)."""
    for part in re.split(r'[=,]', text):
        if '..' in part.split('/'):
            return True
        if part.startswith('/') and part != WORKSPACE_SOURCE and not part.startswith(WORKSPACE_SOURCE + '/'):
            return True
    return False


def _check_arg_value(scanner, flag, spec, value, position):
    if not value or value.startswith('-'):
        raise ScanDefinitionError(N_('%(flag)s needs a value; extra argument %(position)s is not one.'),
                                  flag=flag, position=position)
    if spec.kind == 'int':
        if not value.isdigit() or not spec.minimum <= int(value) <= spec.maximum:
            raise ScanDefinitionError(N_('%(flag)s takes a whole number from %(minimum)s to %(maximum)s.'),
                                      flag=flag, minimum=spec.minimum, maximum=spec.maximum)
    elif spec.kind == 'enum':
        if value not in spec.choices:
            raise ScanDefinitionError(N_('%(flag)s takes one of: %(choices)s.'), flag=flag,
                                      choices=', '.join(spec.choices))
    elif spec.kind == 'enum_list':
        parts = value.split(',')
        if any(part not in spec.choices for part in parts) or len(set(parts)) != len(parts):
            raise ScanDefinitionError(N_('%(flag)s takes a comma-separated list of: %(choices)s.'), flag=flag,
                                      choices=', '.join(spec.choices))
    elif spec.kind in ('glob', 'path', 'rule_id'):
        pattern = {'glob': _PATH_GLOB, 'path': _PATH, 'rule_id': _RULE_ID}[spec.kind]
        if not pattern.match(value):
            raise ScanDefinitionError(N_('%(flag)s has a value it does not take (extra argument %(position)s).'),
                                      flag=flag, position=position)
    else:  # pragma: no cover - a spec this function does not know is a programming error
        raise ScanDefinitionError(N_('%(flag)s is not an allowed extra argument for %(scanner)s.'),
                                  flag=flag, scanner=scanner)


def assert_extra_args_allowed(scanner, tokens) -> list:
    """Validate a definition's extra arguments for `scanner` and return them as a list; raise `ScanDefinitionError`.

    The one validator for both points of K4: saving a definition, and phase 2's argv builder before the tokens are
    appended (after the builder's own arguments, before the targets), so a row written before a rule tightened is
    refused at dispatch too. Refusals name a token by its position and a flag by its name, never echo a value.
    """
    if tokens is None:
        return []
    if not isinstance(tokens, (list, tuple)):
        raise ScanDefinitionError(N_('Extra arguments must be a list of tokens, not a command line.'))
    if len(tokens) > EXTRA_ARGS_MAX_TOKENS:
        raise ScanDefinitionError(N_('At most %(max)s extra arguments are allowed.'), max=EXTRA_ARGS_MAX_TOKENS)
    if not tokens:
        return []
    allowed = EXTRA_ARG_ALLOWLIST.get(scanner)
    if allowed is None:
        raise ScanDefinitionError(N_('%(scanner)s takes no extra arguments.'), scanner=scanner)
    protected = protected_flags(scanner)
    pending = None
    for position, token in enumerate(tokens, start=1):
        if not isinstance(token, str) or not token:
            raise ScanDefinitionError(N_('Extra argument %(position)s is empty or not text.'), position=position)
        if len(token) > EXTRA_ARG_MAX_LENGTH:
            raise ScanDefinitionError(N_('Extra argument %(position)s is longer than %(max)s characters.'),
                                      position=position, max=EXTRA_ARG_MAX_LENGTH)
        kind = name_safety.problem(token)
        if kind:
            raise _safety_refusal(kind, position=position)
        if not _EXTRA_ARG_CHARSET.match(token):
            raise ScanDefinitionError(N_('Extra argument %(position)s holds a character other than letters, digits '
                                         'and . _ / : = , @ + * %% -.'), position=position)
        if '://' in token:
            raise ScanDefinitionError(N_('Extra argument %(position)s holds an address; a scan definition cannot '
                                         'point a scanner at another server.'), position=position)
        if _absolute_path_problem(token):
            raise ScanDefinitionError(N_('Extra argument %(position)s names a path outside %(root)s.'),
                                      position=position, root=WORKSPACE_SOURCE)
        if pending is not None:
            flag, spec = pending
            _check_arg_value(scanner, flag, spec, token, position)
            pending = None
            continue
        if not token.startswith('--'):
            if token.startswith('-'):
                raise ScanDefinitionError(N_('Extra argument %(position)s is a short flag; write the long form '
                                             '(--name).'), position=position)
            raise ScanDefinitionError(N_('Extra argument %(position)s is neither a flag nor the value of one; it '
                                         'would become a scan target.'), position=position)
        flag, has_value, value = token.partition('=')
        if flag in protected:
            raise ScanDefinitionError(N_('%(flag)s is set by Sabotix and cannot be an extra argument.'),
                                      flag=flag)
        spec = allowed.get(flag)
        if spec is None:
            raise ScanDefinitionError(N_('%(flag)s is not an allowed extra argument for %(scanner)s.'),
                                      flag=flag, scanner=scanner)
        if spec.kind == 'bool':
            if has_value:
                raise ScanDefinitionError(N_('%(flag)s takes no value.'), flag=flag)
            continue
        if has_value:
            _check_arg_value(scanner, flag, spec, value, position)
        else:
            pending = (flag, spec)
    if pending is not None:
        raise ScanDefinitionError(N_('%(flag)s needs a value.'), flag=pending[0])
    return list(tokens)


def _string_items(option, raw):
    if isinstance(raw, str):
        raw = re.split(r'[,\n]', raw)
    if not isinstance(raw, (list, tuple)):
        raise ScanDefinitionError(N_('%(option)s must be a list.'), option=option)
    items = []
    for item in raw:
        if not isinstance(item, str):
            raise ScanDefinitionError(N_('Each value of %(option)s must be text.'), option=option)
        item = item.strip()
        if item and item not in items:
            items.append(item)
    return items


def _validate_option(scanner, option, spec, raw, settings):
    """The normalized value, or None for "not set" (the installation's own default applies)."""
    if raw is None:
        return None
    if spec.kind == 'registry_login':
        if isinstance(raw, str) and not raw.strip():
            return None
        try:
            return ms.parse_image_registry_choice(raw)
        except ValueError:
            raise ScanDefinitionError(N_('%(option)s must be a registry profile id or "none".'),
                                      option=option) from None
    if spec.kind == 'dast_login':
        # DAST-20-D: an `n_dast_login` id; whose it is and its host are checked with the target (`_zap_assert_allowed`).
        if isinstance(raw, str) and not raw.strip():
            return None
        if isinstance(raw, bool) or not (isinstance(raw, int) or (isinstance(raw, str) and raw.strip().isdigit())):
            raise ScanDefinitionError(N_('%(option)s must be the id of a DAST login.'), option=option)
        value = int(raw)
        if value < 1:
            raise ScanDefinitionError(N_('%(option)s must be the id of a DAST login.'), option=option)
        return value
    if spec.kind == 'url':
        if isinstance(raw, str) and not raw.strip():
            return None
        from services import dast_target
        try:
            return dast_target.parse_target(raw).url
        except dast_target.TargetRefused as exc:
            raise ScanDefinitionError(dast_target.REFUSALS[exc.code], **exc.params) from None
    if spec.kind == 'text':
        if not isinstance(raw, str):
            raise ScanDefinitionError(N_('%(option)s must be text.'), option=option)
        text = raw.strip()
        if not text:
            return None
        kind = name_safety.problem(text)
        if kind:
            raise _safety_refusal(kind, option=option)
        if len(text) > spec.maximum or not spec.pattern.match(text):
            raise ScanDefinitionError(N_('%(option)s holds a character it does not take, or is too long.'),
                                      option=option)
        return text
    if spec.kind == 'bool':
        if not isinstance(raw, bool):
            raise ScanDefinitionError(N_('%(option)s must be true or false.'), option=option)
        return raw
    if spec.kind == 'int':
        if isinstance(raw, bool) or not (isinstance(raw, int) or (isinstance(raw, str) and raw.strip().isdigit())):
            raise ScanDefinitionError(N_('%(option)s must be a whole number.'), option=option)
        value = int(raw)
        if not spec.minimum <= value <= spec.maximum:
            raise ScanDefinitionError(N_('%(option)s must be from %(minimum)s to %(maximum)s.'), option=option,
                                      minimum=spec.minimum, maximum=spec.maximum)
        return value
    if spec.kind == 'enum':
        if raw not in spec.choices:
            raise ScanDefinitionError(N_('%(option)s must be one of: %(choices)s.'), option=option,
                                      choices=', '.join(spec.choices))
        return raw
    if spec.kind == 'enum_set':
        items = _string_items(option, raw)
        unknown = [item for item in items if item not in spec.choices]
        if unknown:
            raise ScanDefinitionError(N_('%(option)s takes only: %(choices)s.'), option=option,
                                      choices=', '.join(spec.choices))
        return [choice for choice in spec.choices if choice in items] or None
    if spec.kind == 'paths':
        return ms.normalize_scope_paths(raw) or None
    if spec.kind == 'semgrep_rulesets':
        if not raw:
            return None
        if settings is None:
            from flask import current_app
            settings = ms.get_settings(current_app._get_current_object())
        return list(ms.normalize_semgrep_rulesets(raw, settings))
    if spec.kind == 'list':
        items = _string_items(option, raw)
        if len(items) > spec.max_items:
            raise ScanDefinitionError(N_('%(option)s holds more than %(max)s values.'), option=option,
                                      max=spec.max_items)
        for item in items:
            if len(item) > ITEM_MAX_LENGTH:
                raise ScanDefinitionError(N_('A value of %(option)s is longer than %(max)s characters.'),
                                          option=option, max=ITEM_MAX_LENGTH)
            kind = name_safety.problem(item)
            if kind:
                raise _safety_refusal(kind, option=option)
            # A value with no letter or digit (`*`, `**`) would leave every file out and the scan would read as clean
            # (the runner and `k8s_scan_job_service.gitleaks_excludes` refuse it too).
            if (not spec.pattern.match(item) or item.startswith(('-', '/'))
                    or any(part in ('', '.', '..') for part in item.split('/'))
                    or not re.search(r'[A-Za-z0-9]', item)):
                raise ScanDefinitionError(N_('A value of %(option)s holds a character or a path it does not take.'),
                                          option=option)
        return items or None
    raise ScanDefinitionError(N_('%(option)s is not an option of %(scanner)s.'),  # pragma: no cover
                              option=option, scanner=scanner)


def validate_options(scanner, options, settings=None) -> dict:
    """The typed options of a `scanner` definition, normalized; unset options are left out. Raises
    `ScanDefinitionError` for an unknown scanner or option or a refused value (`ScopeError` for a refused path,
    `ManualScanConflict` for a Semgrep ruleset the installation does not allow)."""
    catalog = SCANNER_OPTION_CATALOG.get(scanner)
    if catalog is None:
        raise ScanDefinitionError(N_('%(scanner)s has no scan definition options.'), scanner=scanner)
    if options is None:
        options = {}
    if not isinstance(options, dict):
        raise ScanDefinitionError(N_('Scan definition options must be an object.'))
    unknown = sorted(str(key) for key in options if key not in catalog)
    if unknown:
        raise ScanDefinitionError(N_('Not an option of %(scanner)s: %(options)s.'), scanner=scanner,
                                  options=', '.join(unknown[:5]))
    normalized = {}
    for option, spec in catalog.items():
        value = _validate_option(scanner, option, spec, options.get(option), settings)
        if value is not None:
            normalized[option] = value
    return normalized


def validate_name(name) -> str:
    name = name.strip() if isinstance(name, str) else ''
    if not name:
        raise ScanDefinitionError(N_('A scan definition needs a name.'))
    if len(name) > NAME_MAX_LENGTH:
        raise ScanDefinitionError(N_('A scan definition name is at most %(max)s characters.'), max=NAME_MAX_LENGTH)
    kind = name_safety.problem(name)
    if kind:
        raise _safety_refusal(kind, name=True)
    if not _NAME.match(name):
        raise ScanDefinitionError(N_('A scan definition name starts with a letter or a digit and holds only letters, '
                                     'digits, ".", "_" and "-".'))
    return name


def _assert_runnable_scanner(scanner):
    """The scanner has options and a runner adapter, or is one of `DEFINITION_ONLY_SCANNERS` (saved now, run in part B).
    Used where a definition is saved and where a run is resolved; `assert_runs_now` is what keeps a definition-only
    scanner from starting."""
    from services.k8s_scan_job_service import scanner_is_supported
    if scanner not in SCANNER_OPTION_CATALOG:
        raise ScanDefinitionError(N_('%(scanner)s has no scan definition options.'), scanner=str(scanner)[:50])
    if scanner not in DEFINITION_ONLY_SCANNERS and not scanner_is_supported(scanner):
        raise ScanDefinitionError(N_('%(scanner)s has no runner adapter in this deployment yet.'), scanner=scanner)


def assert_runs_now(definition, settings=None):
    """Refuse to start a run from a definition this deployment cannot run now. DAST-20-B: a ZAP definition runs only
    while a pinned ZAP image is set (Settings, Runner) (MANUAL_SCAN_IMAGE__ZAP with its digest) and ZAP is an enabled scanner
    (`dast_scan_service.runs_now`); otherwise it stays saved, as in part A."""
    scanner = getattr(definition, 'scanner', None)
    if scanner not in DEFINITION_ONLY_SCANNERS:
        return
    from services import dast_scan_service
    reason = dast_scan_service.not_running_reason(settings)
    if reason is None:
        return
    if getattr(settings or ms.get_settings(), 'dispatch_mode', ms.DISPATCH_MODE_DIRECT) == ms.DISPATCH_MODE_RUNNER:
        # RUNNER-01 part 3.2: in `runner` mode the gate's own sentence says what is missing (the page and the API use it).
        raise ScanDefinitionError(reason.msgid, **getattr(reason, 'params', {}))
    raise ScanDefinitionError(N_('DAST scan definitions cannot be run yet: no pinned ZAP image is set (Settings, Runner, '
                                 'ZAP image: MANUAL_SCAN_IMAGE__ZAP with its digest), or ZAP is not among the '
                                 'enabled scanners (MANUAL_SCAN_SCANNERS).'))


def assert_schedulable(definition):
    """DAST-20-C: every definition can be scheduled. A ZAP one runs in its own Environment (required when it was saved),
    without a repository; its window is the schedule's `local_time`. A row without that Environment has nowhere to
    run and is refused here, with a sentence, instead of being skipped every night."""
    if getattr(definition, 'scanner', None) in DEFINITION_ONLY_SCANNERS and definition.environment_id is None:
        raise ScanDefinitionError(N_('A DAST scan definition runs in one environment: choose the environment on the '
                                     'definition before scheduling it.'))


def _validate_environment(session, project_id, environment_id):
    if environment_id is None:
        return None
    from models.native import NativeEnvironment
    environment = session.get(NativeEnvironment, environment_id) if isinstance(environment_id, int) else None
    # Resolved through `product_id`, never the legacy engagement chain (a known trap).
    if environment is None or environment.product_id != project_id:
        raise ScanDefinitionError(N_('The environment does not belong to this project.'))
    return environment_id


def _validate_scope(scanner, scope_paths):
    scope = ms.normalize_scope_paths(scope_paths)
    if scope and scanner == 'Trivy Image':
        # Trivy Image's target is the image reference picked at run time, never a repository path.
        raise ScanDefinitionError(N_('A Trivy Image definition has no repository scope.'))
    if scope and scanner == ZAP:
        raise ScanDefinitionError(N_('A DAST scan definition has no repository scope: its target is a web address.'))
    return scope


# ---------------------------------------------------------------------------------------------------------------------
# Authorization (K3)
# ---------------------------------------------------------------------------------------------------------------------

def can_manage(user, project_id, level=None) -> bool:
    """Whether `user` may write `project_id`'s definitions: an admin or a sec_admin, or the Project's maintainer or
    owner (`routes/manual_scans._access_level` + `MAINTAINER_LEVELS`, the rule for running and scheduling scans).
    A caller that already resolved the user's access level on the Project passes it as `level`, so a page that asks
    twice (can write, can run) resolves it once."""
    if user is None or not getattr(user, 'is_authenticated', False) or project_id is None:
        return False
    if getattr(user, 'role', None) in STAFF_ROLES:
        return True
    if level is None:
        from services.access_service import get_project_access_level
        level = get_project_access_level(user, project_id)
    return level in DEFINITION_WRITE_LEVELS


def require_manage(user, project_id):
    if not can_manage(user, project_id):
        raise ScanDefinitionForbidden(N_("Only the project's maintainers and owners, an admin or a security admin "
                                         'may change its scan definitions.'))


def can_manage_template(user, product_type_id) -> bool:
    """SCANCFG-02 K3: whether `user` may write the templates of the Product `product_type_id` (table n_product_type):
    an admin or a sec_admin, or the Product's maintainer or owner (`get_product_access_level`, which counts teams). A
    Project's maintainer is not a Product's: they override a template in their Project, they do not change it."""
    if user is None or not getattr(user, 'is_authenticated', False) or product_type_id is None:
        return False
    if getattr(user, 'role', None) in STAFF_ROLES:
        return True
    from services.access_service import get_product_access_level
    return get_product_access_level(user, product_type_id) in DEFINITION_WRITE_LEVELS


def require_manage_template(user, product_type_id):
    if not can_manage_template(user, product_type_id):
        raise ScanDefinitionForbidden(N_("Only the product's maintainers and owners, an admin or a security admin "
                                         'may change its scan templates.'))


def _require_manage_row(user, definition):
    """The write check of an existing row: the template rule for a Product's row, the Project rule otherwise."""
    if is_template(definition):
        require_manage_template(user, definition.product_type_id)
    else:
        require_manage(user, definition.project_id)


# ---------------------------------------------------------------------------------------------------------------------
# Owners and resolution (SCANCFG-02)
# ---------------------------------------------------------------------------------------------------------------------

#: Where a definition a Project runs comes from (`effective_definitions`, `definition_source`).
SOURCE_PROJECT = 'project'
SOURCE_PRODUCT = 'product'
#: A turned-off Project row that shares a live template's name: the Project left that template (K2).
SOURCE_OPT_OUT = 'opt_out'


def is_template(definition) -> bool:
    """Whether `definition` is a Product's template (`product_type_id` set) rather than a Project's own row."""
    return getattr(definition, 'product_type_id', None) is not None


def definition_source(definition) -> str:
    return SOURCE_PRODUCT if is_template(definition) else SOURCE_PROJECT


def _project_row(session, project):
    """`project` as a `NativeProject` (it may be one, or its id); None when there is no such Project."""
    from models.native import NativeProject
    if isinstance(project, NativeProject):
        return project
    if isinstance(project, bool) or not isinstance(project, int):
        return None
    return session.get(NativeProject, project)


def _live_templates(session, product_type_id):
    if product_type_id is None:
        return []
    return (session.query(ScanDefinition)
            .filter(ScanDefinition.product_type_id == product_type_id, ScanDefinition.deleted_at.is_(None))
            .order_by(func.lower(ScanDefinition.name), ScanDefinition.id).all())


def list_templates(session, product_type_id):
    """The live templates of Product `product_type_id` (turned on or off), ordered by name."""
    return _live_templates(session, product_type_id)


def effective_definitions(session, project):
    """The definitions `project` (a `NativeProject` or its id) runs, as `[(ScanDefinition, source)]` ordered by name:
    its own live rows (`SOURCE_PROJECT`, or `SOURCE_OPT_OUT` for a turned-off row that shares a live template's name)
    and its Product's live templates whose name none of its own rows takes (`SOURCE_PRODUCT`). Two queries, whatever
    the number of rows. Turned-off rows are listed too: the caller decides whether to show or offer them."""
    project = _project_row(session, project)
    if project is None:
        return []
    own = list_definitions(session, project.id)
    templates = _live_templates(session, project.prod_type_id)
    template_names = {row.name.lower() for row in templates}
    own_names = {row.name.lower() for row in own}
    rows = [(row, SOURCE_OPT_OUT if (not row.enabled and row.name.lower() in template_names) else SOURCE_PROJECT)
            for row in own]
    rows.extend((row, SOURCE_PRODUCT) for row in templates if row.name.lower() not in own_names)
    rows.sort(key=lambda item: (item[0].name.lower(), item[0].id))
    return rows


#: What a Product's template is to one Project (`inherited_view`): inherited (it runs there), overridden (the Project has
#: its own turned-on row of that name) or off (the Project has a turned-off row of that name, K2).
TEMPLATE_INHERITED = 'inherited'
TEMPLATE_OVERRIDDEN = 'overridden'
TEMPLATE_OFF = 'off'
#: The Project's own row of the template's name is turned off, but a person wrote or edited it: it is an override that
#: is turned off (Enable brings it back), not an opt-out ("Turn on again" never deletes it).
TEMPLATE_OVERRIDDEN_OFF = 'overridden_off'

#: The revision note `opt_out_of_template` writes on the row's creating revision.
OPT_OUT_NOTE = 'opt-out of product template'


def opt_out_row_ids(session, rows):
    """The ids among `rows` (Project rows) that are opt-outs and nothing else: turned off, still version 1, with no
    options, extra arguments, scope or environment of their own, and created by `opt_out_of_template` (their first
    revision carries `OPT_OUT_NOTE`). One statement for any number of rows, none when no row is a candidate. A disabled
    override a person wrote has content or a later revision, so it is never in the set."""
    candidates = {row.id for row in rows
                  if not row.enabled and row.version == 1 and row.deleted_at is None and row.environment_id is None
                  and not row.options and not row.extra_args and not row.scope_paths}
    if not candidates:
        return set()
    marked = (session.query(ScanDefinitionRevision.definition_id)
              .filter(ScanDefinitionRevision.definition_id.in_(candidates), ScanDefinitionRevision.version == 1,
                      ScanDefinitionRevision.action == ACTION_CREATED,
                      ScanDefinitionRevision.change_summary == OPT_OUT_NOTE).all())
    return {definition_id for (definition_id,) in marked}


def inherited_view(session, project):
    """What the Project's definitions page lists (SCANCFG-02), from the same two reads as `effective_definitions`
    (and one more for the rows that may be opt-outs): `(own, inherited)`. `own` are the Project's live rows that are
    not an opt-out; `inherited` is one entry per live template of its Product, `{'template', 'state', 'own'}`, `own`
    being the Project's row of that name (None when it inherits). An opt-out row (`opt_out_row_ids`) is the template's
    `TEMPLATE_OFF` state and not among `own`; a turned-off row a person wrote or edited stays in `own` and the template
    is `TEMPLATE_OVERRIDDEN_OFF`."""
    project = _project_row(session, project)
    if project is None:
        return [], []
    rows = list_definitions(session, project.id)
    templates = _live_templates(session, project.prod_type_id)
    template_names = {row.name.lower() for row in templates}
    opt_outs = opt_out_row_ids(session, [row for row in rows if row.name.lower() in template_names])
    by_name = {row.name.lower(): row for row in rows}
    own = [row for row in rows if row.id not in opt_outs]
    inherited = []
    for template in templates:
        mine = by_name.get(template.name.lower())
        if mine is None:
            state = TEMPLATE_INHERITED
        elif mine.id in opt_outs:
            state = TEMPLATE_OFF
        else:
            state = TEMPLATE_OVERRIDDEN if mine.enabled else TEMPLATE_OVERRIDDEN_OFF
        inherited.append({'template': template, 'state': state, 'own': mine})
    return own, inherited


def _project_row_named(session, project_id, name):
    return (session.query(ScanDefinition)
            .filter(ScanDefinition.project_id == project_id, ScanDefinition.deleted_at.is_(None),
                    func.lower(ScanDefinition.name) == name.lower())
            .one_or_none())


def resolve_by_name(session, project, name):
    """The live definition the name `name` means in `project` (a `NativeProject` or its id), or None: the Project's
    own row of that name, turned on or off (its override, or its opt-out), else its Product's template of that name.
    Matched case-insensitively, as both uniqueness indexes are. Whether the row may run (turned on, a runner adapter,
    its Environment) is `resolve_for_run`'s question, not this one's."""
    project = _project_row(session, project)
    text = name.strip() if isinstance(name, str) else ''
    if project is None or not text:
        return None
    own = _project_row_named(session, project.id, text)
    if own is not None or project.prod_type_id is None:
        return own
    return (session.query(ScanDefinition)
            .filter(ScanDefinition.product_type_id == project.prod_type_id, ScanDefinition.deleted_at.is_(None),
                    func.lower(ScanDefinition.name) == text.lower())
            .one_or_none())


# ---------------------------------------------------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------------------------------------------------

def list_definitions(session, project_id, *, include_deleted=False):
    query = session.query(ScanDefinition).filter(ScanDefinition.project_id == project_id)
    if not include_deleted:
        query = query.filter(ScanDefinition.deleted_at.is_(None))
    return query.order_by(func.lower(ScanDefinition.name), ScanDefinition.id).all()


def get_definition(session, definition_id, *, include_deleted=False, for_update=False):
    query = session.query(ScanDefinition).filter(ScanDefinition.id == definition_id)
    if for_update:
        query = query.with_for_update()
    definition = query.one_or_none()
    if definition is None or (definition.deleted_at is not None and not include_deleted):
        raise ScanDefinitionNotFound(N_('Scan definition not found.'))
    return definition


def find_for_api(session, environment, reference):
    """SCANCFG-01 phase 5: the live definition a CI call names, or `ScanDefinitionNotFound`.

    `reference` is the definition's name (matched case-insensitively, as the uniqueness index is) or its id (an int, or
    a string of digits that is no definition's name). The search is bounded by the Environment's Project
    (`product_id`, never the engagement chain), so a definition of another Project, a deleted one and one that never
    existed all read the same, a 404 that reveals nothing. A turned-off definition and one bound to another
    Environment are found here and refused by `resolve_for_run` with their own sentence: they live in the token's own
    Project, so naming them leaks nothing.

    SCANCFG-02: a name resolves through `resolve_by_name` (the Project's own row first, then its Product's template).
    An id may name a Project row or a live template of the Project's Product; a template id the Project overrides or
    left resolves to the Project's row of that name, so the id and the name of one definition always agree."""
    not_found = ScanDefinitionNotFound(N_('Scan definition not found.'))
    project_id = getattr(environment, 'product_id', None)
    if project_id is None or isinstance(reference, bool):
        raise not_found
    project = _project_row(session, project_id)
    if project is None:
        raise not_found

    def by_id(definition_id):
        row = session.get(ScanDefinition, definition_id)
        if row is None or row.deleted_at is not None:
            return None
        if row.project_id == project.id:
            return row
        if is_template(row) and row.product_type_id == project.prod_type_id:
            return resolve_by_name(session, project, row.name)
        return None

    if isinstance(reference, int):
        row = by_id(reference)
    elif isinstance(reference, str):
        text = reference.strip()
        row = resolve_by_name(session, project, text) if text else None
        if row is None and text.isascii() and text.isdigit() and len(text) <= 9:
            row = by_id(int(text))
    else:
        row = None
    if row is None:
        raise not_found
    return row


def list_for_api(session, project_ids, *, environment=None, limit, offset):
    """(rows, total) of the definitions a `scan` token may trigger, per Project: the effective list (SCANCFG-02 K6).

    Each Project in `project_ids` (None: every Project) lists its own live, turned-on definitions with a scanner that
    has a runner adapter (`source` `project`) and the live, turned-on templates of its Product that none of its own
    live rows shadows by name (`source` `product`). A turned-off Project row of a template's name is that Project's
    opt-out and an enabled one its override, so in both cases the template is not listed for it: the same rule
    `resolve_by_name` applies to `definition=<name>`. With `environment`, only its Project, and its own rows only when
    bound to it or to no Environment (a template is never bound to an Environment).

    Each row is `(ScanDefinition, project_id, project name, environment name, source)`: a template's row is the same
    ScanDefinition for each Project that inherits it, so the Project is its own column. Ordered by definition id, then
    Project id, so pages do not overlap. Two statements, whatever the page."""
    from sqlalchemy import exists, literal_column, select, union_all
    from sqlalchemy.orm import aliased
    from models.native import NativeEnvironment, NativeProject
    from services.k8s_scan_job_service import scanner_is_supported
    # DAST-20-C: a ZAP definition is listed too: `definition=<name>` starts it from CI (`dast_scan_service`).
    runnable = [name for name in SCANNER_OPTION_CATALOG if scanner_is_supported(name)]
    ids = None if project_ids is None else list(project_ids)
    live = (ScanDefinition.deleted_at.is_(None), ScanDefinition.enabled.is_(True), ScanDefinition.scanner.in_(runnable))
    own = (select(ScanDefinition.id.label('definition_id'), ScanDefinition.project_id.label('project_id'),
                  literal_column("'project'").label('source'))
           .join(NativeProject, NativeProject.id == ScanDefinition.project_id)
           .where(*live))
    sibling = aliased(ScanDefinition)
    inherited = (select(ScanDefinition.id, NativeProject.id, literal_column("'product'"))
                 .join(NativeProject, NativeProject.prod_type_id == ScanDefinition.product_type_id)
                 .where(*live, ~exists().where(sibling.project_id == NativeProject.id, sibling.deleted_at.is_(None),
                                               func.lower(sibling.name) == func.lower(ScanDefinition.name))))
    if ids is not None:
        own = own.where(ScanDefinition.project_id.in_(ids))
        inherited = inherited.where(NativeProject.id.in_(ids))
    if environment is not None:
        own = own.where(ScanDefinition.project_id == environment.product_id,
                        (ScanDefinition.environment_id.is_(None)) | (ScanDefinition.environment_id == environment.id))
        inherited = inherited.where(NativeProject.id == environment.product_id)
    effective = union_all(own, inherited).subquery()
    total = session.execute(select(func.count()).select_from(effective)).scalar_one()
    page = (select(ScanDefinition, effective.c.project_id, NativeProject.name, NativeEnvironment.name, effective.c.source)
            .select_from(effective)
            .join(ScanDefinition, ScanDefinition.id == effective.c.definition_id)
            .join(NativeProject, NativeProject.id == effective.c.project_id)
            .outerjoin(NativeEnvironment, NativeEnvironment.id == ScanDefinition.environment_id)
            .order_by(effective.c.definition_id, effective.c.project_id)
            .limit(limit).offset(offset))
    return [tuple(row) for row in session.execute(page).all()], total


def revisions(session, definition_id):
    return (session.query(ScanDefinitionRevision).filter(ScanDefinitionRevision.definition_id == definition_id)
            .order_by(ScanDefinitionRevision.version).all())


# ---------------------------------------------------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------------------------------------------------

def _now():
    return datetime.now(timezone.utc)


def _state(definition) -> dict:
    return {
        'name': definition.name,
        'environment_id': definition.environment_id,
        'enabled': bool(definition.enabled),
        'scope_paths': list(definition.scope_paths or []),
        'extra_args': list(definition.extra_args or []),
        'options': dict(definition.options or {}),
    }


def _describe(value):
    if value is None:
        return '(none)'
    if isinstance(value, bool):
        return 'on' if value else 'off'
    if isinstance(value, (list, tuple)):
        return ' '.join(str(item) for item in value) or '(none)'
    return str(value)


def _diff(key, before, after):
    if before == after:
        return None
    if isinstance(before, (list, type(None))) and isinstance(after, (list, type(None))) and (before or after):
        before, after = list(before or []), list(after or [])
        parts = [f'+{item}' for item in after if item not in before] + [f'-{item}' for item in before
                                                                         if item not in after]
        if not parts:     # the same values in another order (extra arguments are an ordered list)
            parts = [f'{_describe(before)} -> {_describe(after)}']
        return f"{key} {' '.join(parts)}"
    return f'{key} {_describe(before)} -> {_describe(after)}'


def change_summary(before, after) -> str:
    """What changed between two states (`_state`), one clause per field: "exclude +docs -vendor; severity_min
    WARNING -> ERROR". Values have passed `name_safety`, so the text holds nothing shaped like a secret."""
    before = before or {}
    clauses = []
    for key in ('name', 'environment_id', 'enabled', 'scope_paths', 'extra_args'):
        clause = _diff(key, before.get(key), after.get(key))
        if clause:
            clauses.append(clause)
    before_options, after_options = before.get('options') or {}, after.get('options') or {}
    for key in sorted(set(before_options) | set(after_options)):
        clause = _diff(key, before_options.get(key), after_options.get(key))
        if clause:
            clauses.append(clause)
    text = '; '.join(clauses)
    if len(text) > CHANGE_SUMMARY_MAX_LENGTH:
        text = text[:CHANGE_SUMMARY_MAX_LENGTH - 3] + '...'
    return text


def _add_revision(session, definition, action, actor, summary):
    session.add(ScanDefinitionRevision(
        definition_id=definition.id, version=definition.version, action=action, name=definition.name,
        environment_id=definition.environment_id, enabled=bool(definition.enabled),
        options=dict(definition.options or {}), extra_args=list(definition.extra_args or []),
        scope_paths=list(definition.scope_paths or []), actor_email=actor.email or None,
        actor_type=actor.actor_type, at=_now(), change_summary=summary or None))


def _audit_detail(definition, action, summary):
    if is_template(definition):
        product = getattr(definition, 'product_type', None)
        owner = f'template of product {getattr(product, "name", None) or definition.product_type_id}'
    else:
        owner = f'of project {definition.project_id}'
    target = ''
    if definition.scanner == ZAP:
        # DAST-20-A: the audit row names the target address and the mode, whatever else changed.
        options = definition.options or {}
        target = f"; target {options.get('target_url')} ({options.get('mode')})"
    return (f'Scan definition {definition.name!r} ({definition.scanner}) {owner}, '
            f'version {definition.version}: {summary or action}{target}')


def _commit(session, definition, action, actor, summary):
    from utils.audit import commit_audited_transaction
    commit_audited_transaction(AUDIT_ACTIONS[action], target_type='scan_definition', target_id=str(definition.id),
                               detail=_audit_detail(definition, action, summary), session=session, actor=actor)


def _assert_registry_login_allowed(options, *, project_id=None, product_type_id=None):
    """MS-07C-SEL: a definition may keep as its registry login only a container image registry profile its owner may
    use (`ms.image_registry_definition_choices`: a Project's, or for a Product's template one open to every Project or
    bound to that Product), or "none". Checked when the login is chosen; the run checks it again against the image's
    host and the Project it runs in."""
    login = (options or {}).get('registry_login')
    if login is None or login == ms.IMAGE_REGISTRY_NO_LOGIN:
        return
    offered = ms.image_registry_definition_choices(project_id=project_id, product_id=product_type_id)
    if not any(item['id'] == login for item in offered):
        raise ScanDefinitionError(N_('The registry login chosen is not an enabled container image registry profile '
                                     'that this Project or Product may use.'))


def _assert_name_free(session, project_id, name, exclude_id=None, *, product_type_id=None):
    """No other live row of the same owner has `name`: the Project's rows, or with `product_type_id` the Product's
    templates. A template and a Project row may share a name: that is how a Project overrides a template."""
    owner = (ScanDefinition.product_type_id == product_type_id if product_type_id is not None
             else ScanDefinition.project_id == project_id)
    query = session.query(ScanDefinition.id).filter(
        owner, ScanDefinition.deleted_at.is_(None), func.lower(ScanDefinition.name) == name.lower())
    if exclude_id is not None:
        query = query.filter(ScanDefinition.id != exclude_id)
    if query.first() is not None:
        if product_type_id is not None:
            raise ScanDefinitionConflict(N_('This product already has a scan template called %(name)s.'), name=name)
        raise ScanDefinitionConflict(N_('This project already has a scan definition called %(name)s.'), name=name)


def _flush_or_conflict(session, name, *, template=False):
    """Flush in a savepoint; a duplicate name lost to a concurrent writer (SQLSTATE 23505) is a conflict, anything
    else is raised as it is."""
    try:
        with session.begin_nested():
            session.flush()
    except IntegrityError as exc:
        session.rollback()
        if ms._is_unique_violation(exc):
            if template:
                raise ScanDefinitionConflict(N_('This product already has a scan template called %(name)s.'),
                                             name=name) from None
            raise ScanDefinitionConflict(N_('This project already has a scan definition called %(name)s.'),
                                         name=name) from None
        raise


def _rolls_back(write):
    """A refused or failed write leaves nothing behind: no half-edited definition in the session and no row lock
    (`get_definition(for_update=True)`) held past the refusal."""
    @functools.wraps(write)
    def wrapper(session, *args, **kwargs):
        try:
            return write(session, *args, **kwargs)
        except Exception:
            session.rollback()
            raise
    return wrapper


def _zap_complete(options, *, name, before, confirm_active, actor):
    """A ZAP definition's validated options, completed (DAST-20-A): the target is required; spider minutes, mode and
    service take their defaults; the stream title is `DAST <name>` written once, at creation, and never changes (a
    renamed definition keeps its stream; a differing value is refused). Active mode is saved only with an explicit
    confirmation (`confirm_active`), which records who and when for this host; an unchanged active definition keeps its
    confirmation, a changed host or a switch from passive asks again, and passive drops it. `before` is the stored options
    of an existing definition, None at creation."""
    from services import dast_target
    catalog = SCANNER_OPTION_CATALOG[ZAP]
    before = before or {}
    options = {key: value for key, value in options.items() if key not in ZAP_CONFIRMATION_KEYS}
    if not options.get('target_url'):
        raise ScanDefinitionError(N_('A DAST scan definition needs the web address to scan.'))
    title = before.get('stream_title') or f'{STREAM_TITLE_PREFIX}{name}'
    if options.get('stream_title') not in (None, title):
        raise ScanDefinitionError(N_('The stream title is written when the definition is created and never changes.'))
    options['stream_title'] = title
    for option in ('spider_minutes', 'mode', 'service'):
        options.setdefault(option, catalog[option].default)
    if options.get('auth_check_url'):
        # DAST-20-D: the check address carries the token, so it must be on the target's own origin (scheme, host,
        # port), and it means something only with a login.
        if not options.get('login'):
            raise ScanDefinitionError(N_('A check address is asked with the scan login: choose a login, or leave the '
                                         'check address empty.'))
        if not same_origin(options['target_url'], options['auth_check_url']):
            raise ScanDefinitionError(N_('The check address must be on the same scheme, host and port as the web '
                                         'address to scan.'))
    _zap_api_complete(options)
    from services import dast_api_spec
    if dast_api_spec.writes_requested(options):
        # DAST-20-E: an API scan that may send the document's operations beyond GET changes data like active mode does,
        # so it needs the same confirmation (and, at save, enqueue and dispatch, the host row's `active_allowed`).
        host = dast_target.parse_target(options['target_url']).host
        if (dast_api_spec.writes_requested(before) and before.get('active_confirmed_by')
                and before.get('active_confirmed_host') == host):
            options.update({key: before[key] for key in ZAP_CONFIRMATION_KEYS if before.get(key) is not None})
        elif confirm_active:
            options.update(active_confirmed_by=actor.email or actor.name,
                           active_confirmed_at=_now().isoformat(timespec='seconds'), active_confirmed_host=host)
        elif options['mode'] == 'active':
            raise ScanDefinitionError(N_('Active mode changes data on the target: tick the confirmation that you are '
                                         'allowed to run an active scan against it.'))
        else:
            raise ScanDefinitionError(N_('Operations that change data need the same confirmation as active mode: tick '
                                         'the confirmation that you are allowed to send them to this address.'))
    return options


def _zap_api_complete(options):
    """DAST-20-E: the API scan options of a ZAP definition, checked and trimmed in place. No source (or `none`) is a
    web scan: every API option is dropped, so a web definition stores what it stored before part E. `url` needs the
    document's address on the target's scheme, host and port; `repository` a relative .json, .yaml or .yml path and the
    branch or tag to read it at. The fields of the other source are dropped, and `api_writes` exists only for an API
    scan. Whether the Project has a readable repository is `_zap_assert_allowed`'s (it reads the database)."""
    from services import dast_api_spec
    source = options.get('api_source') or dast_api_spec.SOURCE_NONE
    if source == dast_api_spec.SOURCE_NONE:
        for key in ('api_source', 'api_spec_url', 'api_spec_path', 'api_spec_ref', 'api_writes'):
            options.pop(key, None)
        return
    if source == dast_api_spec.SOURCE_URL:
        options.pop('api_spec_path', None)
        options.pop('api_spec_ref', None)
        if not options.get('api_spec_url'):
            raise ScanDefinitionError(N_('An API scan from an address needs the address of the OpenAPI document.'))
        if not same_origin(options['target_url'], options['api_spec_url']):
            raise ScanDefinitionError(N_('The API document address must be on the scheme, host and port of the web '
                                         'address to scan.'))
    else:
        options.pop('api_spec_url', None)
        if not dast_api_spec.REPOSITORY_PATH.match(options.get('api_spec_path') or ''):
            raise ScanDefinitionError(N_('An API scan from the repository needs the path of the OpenAPI document: a '
                                         'relative path to a .json, .yaml or .yml file.'))
        if not options.get('api_spec_ref'):
            raise ScanDefinitionError(N_('An API scan from the repository needs the branch or tag to read the document '
                                         'at.'))
        try:
            options['api_spec_ref'] = ms.validate_ref(options['api_spec_ref'])
        except ms.ManualScanError as exc:
            raise ScanDefinitionError(exc.msgid, **getattr(exc, 'params', {})) from None
    if not options.get('api_writes'):
        options.pop('api_writes', None)


def _zap_assert_allowed(session, project_id, options):
    """The target (and, for active mode, the host's `active_allowed`) is on the DAST host list of the Project's Product
    or on the installation-wide list; `ScanDefinitionError` with the host list's own sentence otherwise (SEC-14-style
    authority: a maintainer cannot scan a host the Product's owner did not list). Never resolves DNS."""
    from models.native import NativeProject
    from services import dast_scan_host_service as hosts
    from services import dast_api_spec
    project = session.get(NativeProject, project_id)
    product = getattr(project, 'product', None)
    try:
        # DAST-20-E: an API scan that may send operations beyond GET asks the host list as an active scan does.
        target = hosts.assert_target_allowed(session, getattr(project, 'prod_type_id', None), options['target_url'],
                                             mode=dast_api_spec.host_mode(options),
                                             product_name=getattr(product, 'name', None))
    except hosts.DastHostError as exc:
        raise ScanDefinitionError(exc.msgid, **exc.params) from None
    if dast_api_spec.api_source(options) == dast_api_spec.SOURCE_REPOSITORY:
        # DAST-20-E: the document is read from the Project's repository when a run is queued; refuse now a Project
        # whose repository cannot be read at all (no address, no connection, a provider that reads no files). Database
        # only: nothing is requested from the SCM host when a definition is saved.
        from services import dast_route_sources as sources
        try:
            sources.resolve_project_repository(project)
        except sources.DastRouteSourceError as exc:
            raise ScanDefinitionError(exc.msgid, **exc.params) from None
    if options.get('login') is not None:
        # DAST-20-D: a login of the Project's own Product, turned on, for exactly the target's host.
        from services import dast_login_service as logins
        try:
            logins.assert_usable(session, getattr(project, 'prod_type_id', None), options['login'], target.host)
        except logins.DastLoginError as exc:
            raise ScanDefinitionError(exc.msgid, **exc.params) from None


def same_origin(first, second) -> bool:
    """Whether two addresses share scheme, host and effective port (DAST-20-D: where a bearer token may go)."""
    from services import dast_target
    try:
        a, b = dast_target.parse_target(first), dast_target.parse_target(second)
    except dast_target.TargetRefused:
        return False
    return (a.scheme, a.host, a.effective_port) == (b.scheme, b.host, b.effective_port)


@_rolls_back
def create_definition(session, user, *, project_id=None, name, scanner, options=None, extra_args=None,
                      scope_paths=None, environment_id=None, enabled=True, settings=None, product_type_id=None,
                      change_note=None, staged_audit=None, confirm_active=False):
    """Create a definition (version 1) with its first revision and its audit row, in one commit. With
    `product_type_id` instead of `project_id` it is that Product's template (SCANCFG-02): written by the Product's
    maintainer or owner, an admin or a sec_admin, never bound to an Environment, its name unique within the Product.

    SCANCFG-03: with a list as `staged_audit` nothing is committed. The row, its revision and its audit row are staged
    in the caller's transaction (the audit row is appended to the list), so a definition saved from a run commits with
    that run's job and schedule or not at all; the caller forwards the audit rows after its commit
    (`utils.audit.forward_audit`). A refusal still rolls the whole transaction back.

    DAST-20-A: a ZAP definition needs an Environment and a target on the DAST host list, is never a Product template,
    and saves active mode only with `confirm_active` (`_zap_complete`, `_zap_assert_allowed`)."""
    from models.native import NativeProduct, NativeProject
    from utils.audit import human_actor
    if (project_id is None) == (product_type_id is None):
        raise ScanDefinitionError(N_('A scan definition belongs to one project or to one product.'))
    if product_type_id is not None:
        if session.get(NativeProduct, product_type_id) is None:
            raise ScanDefinitionNotFound(N_('Product not found.'))
        require_manage_template(user, product_type_id)
        if environment_id is not None:
            raise ScanDefinitionError(N_('A product template runs on every environment; it cannot be bound to one.'))
    else:
        if session.get(NativeProject, project_id) is None:
            raise ScanDefinitionNotFound(N_('Project not found.'))
        require_manage(user, project_id)
    actor = human_actor(user)
    name = validate_name(name)
    _assert_runnable_scanner(scanner)
    if scanner == ZAP:
        if product_type_id is not None:
            raise ScanDefinitionError(N_('A DAST scan definition belongs to one environment of one project; it cannot '
                                         'be a product template.'))
        if environment_id is None:
            raise ScanDefinitionError(N_('A DAST scan definition belongs to one environment: choose it.'))
    validated = validate_options(scanner, options, settings)
    if scanner == ZAP:
        validated = _zap_complete(validated, name=name, before=None, confirm_active=confirm_active, actor=actor)
        _zap_assert_allowed(session, project_id, validated)
    definition = ScanDefinition(
        project_id=project_id, product_type_id=product_type_id, name=name, scanner=scanner,
        environment_id=_validate_environment(session, project_id, environment_id),
        options=validated,
        extra_args=assert_extra_args_allowed(scanner, extra_args),
        scope_paths=_validate_scope(scanner, scope_paths), enabled=bool(enabled), version=1,
        created_by_email=actor.email or None, updated_by_email=actor.email or None, created_at=_now())
    _assert_registry_login_allowed(definition.options, project_id=project_id, product_type_id=product_type_id)
    _assert_name_free(session, project_id, name, product_type_id=product_type_id)
    session.add(definition)
    _flush_or_conflict(session, name, template=product_type_id is not None)
    summary = change_note or change_summary({}, _state(definition))
    _add_revision(session, definition, ACTION_CREATED, actor, summary)
    if staged_audit is not None:
        from utils.audit import log_action
        staged_audit.append(log_action(
            AUDIT_ACTIONS[ACTION_CREATED], target_type='scan_definition', target_id=str(definition.id),
            detail=_audit_detail(definition, ACTION_CREATED, summary), session=session, commit=False, actor=actor))
        return definition
    _commit(session, definition, ACTION_CREATED, actor, summary)
    return definition


_UNSET = object()


@_rolls_back
def update_definition(session, user, definition_id, *, expected_version=None, name=_UNSET, options=_UNSET,
                      extra_args=_UNSET, scope_paths=_UNSET, environment_id=_UNSET, enabled=_UNSET, settings=None,
                      confirm_active=False):
    """Change a definition: a new version, a new revision and its audit row, in one commit. Only the fields passed
    change (`environment_id=None` means every environment of the Project). The scanner cannot change: its options
    belong to it, so another scanner is another definition. Returns the definition unchanged, with no revision and no
    audit row, when nothing changed. `expected_version` refuses an edit made over a newer version.

    DAST-20-A: for a ZAP definition the stream title stays what it was whatever the name becomes, the target and mode
    are checked against the DAST host list whenever the options are saved and when the definition is turned on again,
    and active mode is saved only with `confirm_active` (a change of host asks again)."""
    from utils.audit import human_actor
    definition = get_definition(session, definition_id, for_update=True)
    _require_manage_row(user, definition)
    actor = human_actor(user)
    if expected_version is not None and expected_version != definition.version:
        raise ScanDefinitionConflict(N_('The scan definition changed since it was opened (version %(version)s now).'),
                                     version=definition.version)
    before = _state(definition)
    scanner = definition.scanner
    if name is not _UNSET:
        name = validate_name(name)
        if name.lower() != definition.name.lower():
            _assert_name_free(session, definition.project_id, name, exclude_id=definition.id,
                              product_type_id=definition.product_type_id)
        definition.name = name
    if options is not _UNSET:
        kept = (definition.options or {}).get('registry_login')
        definition.options = validate_options(scanner, options, settings)
        if scanner == ZAP:
            definition.options = _zap_complete(definition.options, name=definition.name, before=before['options'],
                                               confirm_active=confirm_active, actor=actor)
        if (definition.options or {}).get('registry_login') != kept:
            # MS-07C-SEL: a login is checked when it is chosen; one kept from before is checked by its run.
            _assert_registry_login_allowed(definition.options, project_id=definition.project_id,
                                           product_type_id=definition.product_type_id)
    if extra_args is not _UNSET:
        definition.extra_args = assert_extra_args_allowed(scanner, extra_args)
    if scope_paths is not _UNSET:
        definition.scope_paths = _validate_scope(scanner, scope_paths)
    if environment_id is not _UNSET:
        if is_template(definition) and environment_id is not None:
            raise ScanDefinitionError(N_('A product template runs on every environment; it cannot be bound to one.'))
        definition.environment_id = _validate_environment(session, definition.project_id, environment_id)
    if enabled is not _UNSET:
        definition.enabled = bool(enabled)
    if scanner == ZAP:
        if definition.environment_id is None:
            raise ScanDefinitionError(N_('A DAST scan definition belongs to one environment: choose it.'))
        # Every save that carries the options, and turning a definition on again, asks the host list once more: a host
        # removed since, or one whose active permission was taken away, blocks the save. A rename alone does not.
        if options is not _UNSET or (definition.enabled and not before['enabled']):
            _zap_assert_allowed(session, definition.project_id, definition.options or {})
    after = _state(definition)
    if after == before:
        session.rollback()
        return get_definition(session, definition_id)
    if set(key for key in after if after[key] != before[key]) == {'enabled'}:
        action = ACTION_ENABLED if after['enabled'] else ACTION_DISABLED
    else:
        action = ACTION_UPDATED
    definition.version += 1
    definition.updated_by_email = actor.email or None
    definition.updated_at = _now()
    _flush_or_conflict(session, definition.name, template=is_template(definition))
    summary = change_summary(before, after)
    _add_revision(session, definition, action, actor, summary)
    _commit(session, definition, action, actor, summary)
    return definition


def _live_template_named(session, product_type_id, name):
    if product_type_id is None:
        return None
    return (session.query(ScanDefinition)
            .filter(ScanDefinition.product_type_id == product_type_id, ScanDefinition.deleted_at.is_(None),
                    func.lower(ScanDefinition.name) == name.lower()).one_or_none())


@_rolls_back
def opt_out_of_template(session, user, project_id, template_id):
    """SCANCFG-02 K2: the Project `project_id` leaves its Product's template `template_id`: a turned-off Project row of
    the same name (the template's scanner, no options), written like any other row (a revision, an audit row). A
    template the Project's Product does not own is not found; a Project that already has a row of that name is a
    conflict, as for any create. Whoever may change the Project's definitions may do it."""
    project = _project_row(session, project_id)
    template = get_definition(session, template_id)
    if project is None or not is_template(template) or template.product_type_id != project.prod_type_id:
        raise ScanDefinitionNotFound(N_('Scan definition not found.'))
    return create_definition(session, user, project_id=project.id, name=template.name, scanner=template.scanner,
                             enabled=False, change_note=OPT_OUT_NOTE)


@_rolls_back
def turn_on_template_again(session, user, project_id, definition_id, *, expected_version=None):
    """The other half of K2: delete the Project's opt-out row (`opt_out_row_ids`: created by `opt_out_of_template`, never
    touched since) of a live template's name, so the template applies again. Not found for any other row: another
    Project's, turned on, a disabled override a person wrote or edited (it keeps its options and is turned on with
    Enable), or without a live template of that name."""
    row = get_definition(session, definition_id)
    project = _project_row(session, project_id)
    if (project is None or row.project_id != project.id or row.enabled
            or _live_template_named(session, project.prod_type_id, row.name) is None
            or row.id not in opt_out_row_ids(session, [row])):
        raise ScanDefinitionNotFound(N_('Scan definition not found.'))
    return delete_definition(session, user, definition_id, expected_version=expected_version)


@_rolls_back
def delete_definition(session, user, definition_id, *, expected_version=None):
    """Delete a definition softly (`deleted_at`, disabled): a new version and revision, and its audit row, in one
    commit. Jobs and schedules that name it keep a real row; its name is free again."""
    from utils.audit import human_actor
    definition = get_definition(session, definition_id, for_update=True)
    _require_manage_row(user, definition)
    actor = human_actor(user)
    if expected_version is not None and expected_version != definition.version:
        raise ScanDefinitionConflict(N_('The scan definition changed since it was opened (version %(version)s now).'),
                                     version=definition.version)
    definition.enabled = False
    definition.deleted_at = _now()
    definition.version += 1
    definition.updated_by_email = actor.email or None
    definition.updated_at = definition.deleted_at
    _add_revision(session, definition, ACTION_DELETED, actor, 'deleted')
    _commit(session, definition, ACTION_DELETED, actor, 'deleted')
    return definition


# ---------------------------------------------------------------------------------------------------------------------
# The snapshot a job freezes (read by phase 2's enqueue)
# ---------------------------------------------------------------------------------------------------------------------

def _encode(spec, value):
    if spec.encode == 'csv':
        return ','.join(value)
    if spec.encode == 'minutes':
        return f'{int(value)}m'
    if spec.encode == 'at_or_above':
        return list(spec.choices[spec.choices.index(value):])
    return list(value) if isinstance(value, list) else value


def apply_definition(snapshot, definition) -> dict:
    """`snapshot` (a job's `config_snapshot`) with `definition` frozen into it: its identity and version, its options
    and extra arguments as stored, and each set option under the key its argv builder reads. An option the definition
    leaves unset is not written, so the installation's setting applies; a set one replaces it. Pure: returns a new
    dict. The extra arguments are checked again here, so a row stored before a rule tightened is refused."""
    scanner = definition.scanner
    catalog = SCANNER_OPTION_CATALOG.get(scanner, {})
    frozen = dict(snapshot or {})
    frozen.update({
        'definition_id': definition.id,
        'definition_scanner': scanner,
        'definition_name': definition.name,
        'definition_version': definition.version,
        'definition_options': dict(definition.options or {}),
        'definition_extra_args': assert_extra_args_allowed(scanner, list(definition.extra_args or [])),
        # SCANCFG-02 K5: where the definition came from; a Product's template also names its Product.
        'definition_source': definition_source(definition),
    })
    if is_template(definition):
        product = getattr(definition, 'product_type', None)
        frozen['definition_owner'] = getattr(product, 'name', None)
    options = definition.options or {}
    for option, value in options.items():
        spec = catalog.get(option)
        if spec is not None and value is not None and spec.kind != 'registry_login':
            frozen[spec.snapshot_key] = _encode(spec, value)
    if scanner == 'Gitleaks' and options.get('no_default_excludes') is True:
        for option in ('exclude_paths', 'exclude_files'):
            if not options.get(option):
                frozen[catalog[option].snapshot_key] = []
    return frozen


# ---------------------------------------------------------------------------------------------------------------------
# The run path (phase 2)
# ---------------------------------------------------------------------------------------------------------------------

#: `scan_schedule.last_error` of a schedule whose definition was deleted; the schedule job turns the schedule off in the
#: same run (organizer decision 2026-10-23). A fixed sentence: no exception text reaches the schedules page.
SCHEDULE_DEFINITION_DELETED = N_('The scan definition %(name)s this schedule ran was deleted, so the schedule was turned '
                                 'off. Choose another definition or scanners and turn it on again.')
#: `scan_schedule.last_error` of a run skipped because its definition is turned off; the schedule stays on, so turning
#: the definition on again is enough.
SCHEDULE_DEFINITION_DISABLED = N_('The scan definition %(name)s this schedule runs is turned off; no scan was queued.')


def resolve_for_run(session, definition, environment):
    """The definition a run of `environment` may use, or a refusal: it exists and is not deleted, it is turned on, it
    belongs to the environment's Project (resolved through `product_id`, never the legacy engagement chain) and, when it
    is bound to one Environment, that is this one; its scanner still has a runner adapter. `definition` is a
    `ScanDefinition` or its id. The row is read again, so a definition deleted or turned off since a page was opened
    is refused here.

    SCANCFG-02: a Product's template runs on an environment whose Project belongs to that Product, and only while the
    Project has no live row of the same name; when it has one, that row is the one resolved (and refused if it is
    turned off: the Project left the template), so a run named by the template's id and one named by its name agree."""
    definition_id = definition.id if isinstance(definition, ScanDefinition) else definition
    if isinstance(definition_id, bool) or not isinstance(definition_id, int):
        raise ScanDefinitionNotFound(N_('Scan definition not found.'))
    row = get_definition(session, definition_id)
    if is_template(row):
        project = _project_row(session, getattr(environment, 'product_id', None))
        if project is None or project.prod_type_id != row.product_type_id:
            raise ScanDefinitionError(N_("The scan definition does not belong to this environment's project."))
        row = _project_row_named(session, project.id, row.name) or row
    if not row.enabled:
        raise ScanDefinitionError(N_('The scan definition %(name)s is turned off.'), name=row.name)
    # A template's Product was checked above (and a template is never bound to an Environment).
    if not is_template(row) and (environment is None or row.project_id != getattr(environment, 'product_id', None)):
        raise ScanDefinitionError(N_("The scan definition does not belong to this environment's project."))
    if row.environment_id is not None and row.environment_id != environment.id:
        raise ScanDefinitionError(N_('The scan definition %(name)s runs only on another environment of this project.'),
                                  name=row.name)
    _assert_runnable_scanner(row.scanner)
    return row


def resolve_for_schedule(session, project_id, named):
    """SCANCFG-02 K4: the row a schedule of Project `project_id` runs now, when it stores `named` (its
    `scan_schedule.definition_id` row, or None when that row is gone): `named`'s name resolved in the Project
    (`resolve_by_name`: an override or an opt-out added since wins over a template, a template stands in for a deleted
    Project row and the other way round). A live `named` whose name no longer resolves there (a template of a Product
    the Project left) is returned as it is, so `resolve_for_run` refuses it with its own sentence; None means the
    schedule's definition is deleted. The row is not checked for being turned on: the caller says why it skips."""
    if named is None:
        return None
    resolved = resolve_by_name(session, project_id, named.name)
    if resolved is not None:
        return resolved
    return named if named.deleted_at is None else None


def extra_args_argv(scanner, tokens) -> list:
    """The extra arguments as the argv builder appends them: validated again (`assert_extra_args_allowed`, the second
    point of K4, at dispatch) and every flag with a separate value joined into one `--flag=value` token. The meaning is
    the scanner's own (cobra and click both read `--flag=value`); the point is that no value stands alone in the
    argument list, so a path value under /workspace/src is never read by run-scanner as one of Trivy's scan targets
    (`trivy_source_targets`, `maven_scan_targets` take every standalone `/workspace/src...` argument)."""
    tokens = assert_extra_args_allowed(scanner, tokens)
    allowed = EXTRA_ARG_ALLOWLIST.get(scanner, {})
    argv, index = [], 0
    while index < len(tokens):
        token = tokens[index]
        flag, has_value, _value = token.partition('=')
        spec = allowed.get(flag)
        if not has_value and spec is not None and spec.kind != 'bool':
            argv.append(f'{flag}={tokens[index + 1]}')
            index += 2
            continue
        argv.append(token)
        index += 1
    return argv


def _csv(value):
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [part.strip() for part in re.split(r'[,\n]+', str(value or '')) if part.strip()]


def run_summary(snapshot, scanner=None):
    """What a run from a definition left out and added, from the job's frozen `config_snapshot`: the keys the import
    stores in its scan metadata (`services/parsers/scan_meta.py`) and the job page can show. None for a job without a
    definition, so such a job's import is what it always was.

    Keys (empty ones left out): `definition_name`, `definition_version`, `excluded_paths` (Trivy `--skip-dirs` paths,
    Semgrep `--exclude` globs, Gitleaks directory names), `excluded_files` (Gitleaks file name globs), `excluded_rules`
    (Semgrep `--exclude-rule`), `severity_filter` (the severities the scanner was asked to report), `ignore_unfixed`
    (Trivy), `repo_config_ignored` (Gitleaks did not extend the repository's `.gitleaks.toml`) and `extra_args`. The
    values are what the run used, whichever source they came from (a Semgrep definition that leaves `exclude` unset
    ran with the installation's list, and says so)."""
    snapshot = snapshot or {}
    if snapshot.get('definition_id') is None:
        return None
    scanner = scanner or snapshot.get('definition_scanner')
    summary = {
        'definition_name': snapshot.get('definition_name'),
        'definition_version': snapshot.get('definition_version'),
        # SCANCFG-02 K5: written for a Product's template only; a Project's own definition and every run before
        # templates carry no key, so their stored metadata and the text read from it stay what they were.
        'definition_source': (SOURCE_PRODUCT if snapshot.get('definition_source') == SOURCE_PRODUCT else None),
    }
    if scanner == 'Trivy':
        summary['excluded_paths'] = _csv(snapshot.get('trivy_skip_dirs'))
    if scanner in ('Trivy', 'Trivy Image'):
        summary['severity_filter'] = _csv(snapshot.get('trivy_severity'))
        summary['ignore_unfixed'] = True if snapshot.get('trivy_ignore_unfixed') is True else None
    if scanner == 'Semgrep':
        summary['excluded_paths'] = _csv(snapshot.get('semgrep_exclude'))
        summary['excluded_rules'] = _csv(snapshot.get('semgrep_exclude_rules'))
        summary['severity_filter'] = _csv(snapshot.get('semgrep_severity'))
    if scanner == 'Gitleaks':
        from types import SimpleNamespace
        from services.k8s_scan_job_service import gitleaks_excludes
        try:
            dirs, files = gitleaks_excludes(SimpleNamespace(config_snapshot=snapshot))
        except ms.ManualScanError:      # refused at dispatch: the job did not run with them
            dirs, files = (), ()
        summary['excluded_paths'] = list(dirs)
        summary['excluded_files'] = list(files)
        summary['repo_config_ignored'] = True if snapshot.get('gitleaks_honor_repo_config') is False else None
    if snapshot.get('definition_scanner') in (None, scanner):
        summary['extra_args'] = list(snapshot.get('definition_extra_args') or [])
    return {key: value for key, value in summary.items() if value not in (None, '', [], {})} or None
