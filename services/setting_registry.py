"""One registry for the settings that used to be set only through the environment (SET-02).

Each key states its type, bounds, code default, page section, who may edit it and what a change does. The settings
sections are rendered from it, saves are validated against it, and readers take their default from
`default_of(key)` instead of repeating a literal. MT-05 adds a scope field; the older `SETTINGS_META` rows move
here over time (not in this work).

Save rules (plan "Kaydetme"):
- the form carries the value each field showed; only a field whose value changed is written, so a value the page
  showed from the environment or the code default is never frozen into the database;
- an invalid field is not saved and says why; the valid ones are saved;
- a field marked `confirm` (a behaviour that closes or accepts findings, or logs source code) is written only when
  the form also carries its confirmation: the server checks, so skipping the client step changes nothing;
- each changed key writes one `settings_update` audit row (old → new, with where the old value came from); "reset to
  default" deletes the row and writes `settings_reset`;
- a `secret` key (INT-03 part 2) is write-only: the page shows whether it is set and where the value comes from, never
  the value (not even in a hidden field); an empty field keeps it, and a typed value is written without being compared
  with the stored one; its audit rows say `***`. Only the `secret` type is secret.

Groups arrive one per MR, in the plan's order A → C → D → E → B → F. Registered: A, C, D, E, B, F, the
Advisory tab (organizer, 2026-09-30) and the Intel feed section (INT-03 part 2).
New keys may start here too: CIGEN-01's `CI_RECIPE_IMAGE_OVERRIDES` was never an environment setting, nor was the Mail
tab's weekly report schedule (OPS-02, user decision S4).
The two switches the Threat Intel page used to write itself (`NO_FIX_AUTO_RA_ENABLED`, `VULN_INTEL_AUTO_FETCH_ENABLED`)
joined sections A and B (SET-02 follow-up to SET-04): that form is gone, so this save is their only writer.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import time as time_of_day

# Marked with the plain name: `pybabel extract` (scripts/i18n.sh) knows `lazy_gettext`, not an alias (I18N-05).
from flask_babel import force_locale, gettext, lazy_gettext
from typing import Literal

from services.locale_service import ShownText
from services.schedule import WEEKDAYS, clock, clock_change_hours_text, hhmm, in_clock_change_hours
from utils.role_mapping import DEFAULT_MANAGER_GROUP, valid_manager_group

SECURITY_CONFIG = 'security_config'   # admin or sec_admin
ADMIN = 'admin'

SOURCE_DATABASE, SOURCE_ENV, SOURCE_DEFAULT = 'database', 'env', 'default'


class SettingValueError(ValueError):
    """A value this key does not accept; the message is shown next to the field."""


@dataclass(frozen=True)
class SettingSpec:
    key: str
    type: Literal['bool', 'int', 'float', 'enum', 'image_ref', 'image_digest', 'git_ref', 'dns_label',
                  'k8s_quantity', 'k8s_cpu', 'url', 'multi', 'image_map', 'k8s_volume_ref',
                  'k8s_pvc_ref', 'k8s_name', 'schedule_time', 'secret', 'idp_alias', 'keycloak_group', 'text',
                  'duration']
    default: object
    group: tuple                        # (page, section)
    label: str
    help: str = ''
    minimum: float | None = None
    maximum: float | None = None
    choices: tuple = ()
    edit_role: Literal['admin', 'security_config'] = SECURITY_CONFIG
    effect: Literal['live', 'next_job', 'restart'] = 'live'
    secret: bool = False
    warning: str = ''                   # shown next to the field, and in the confirmation
    confirm: bool = False               # a change needs an explicit confirmation (user decision 1)
    advanced: bool = False              # shown under "Advanced"
    choice_labels: dict = field(default_factory=dict)
    scale: int = 1                      # stored value = page value x scale (bytes shown as MB)
    unit: str = ''                      # the page unit, e.g. 'MB'
    # k8s_quantity bounds are in MiB, k8s_cpu bounds in millicores (`minimum`/`maximum`).
    invalidates: tuple = ()             # shared-CACHE keys a saved change must drop (readers that cache it)
    # 'module:function' giving the confirmation step's text for the new value (e.g. how many findings it closes);
    # the static `warning` when empty or when the function returns nothing.
    confirm_text: str = ''
    # (endpoint, label, roles): a link shown under the field to the roles named (ISSUE-AUTOBIND-01 part B: the rollout
    # preview beside the automatic-target switch). The endpoint does its own access check.
    help_link: tuple = ()

    def __post_init__(self):
        # INT-03 part 2: a secret is write-only, and only the `secret` type is (the page prints every other type's
        # value, in its field and in a hidden `original__` field). `secret` follows from the type. A default would be
        # a credential in the code; a confirmation step carries the new value through the session and the page.
        if self.type == 'secret':
            object.__setattr__(self, 'secret', True)
            if self.default != '' or self.confirm:
                raise ValueError(f'{self.key}: a secret setting has no default and no confirmation step')
        elif self.secret:
            raise ValueError(f'{self.key}: only the secret type is secret (the page prints any other type)')


NO_FIX_PAGE = ('threat-intel', 'No-Fix')

_SPECS = (
    # --- A. Threat Intel / No-Fix -------------------------------------------------------------------------------
    # The master switch, first in its section. The Threat Intel page used to save it with its own form, together with
    # the EPSS/KEV switch. Admin only and confirmed, like the other switches that let the application accept or close
    # findings on its own: with it on, a sweep risk-accepts findings with no approver.
    SettingSpec('NO_FIX_AUTO_RA_ENABLED', 'bool', False, NO_FIX_PAGE, lazy_gettext('Awaiting-fix acceptance'),
                lazy_gettext('Automatically risk-accept dependency findings while a fresh advisory covers the installed version '
                             'and names no patched version and the package registry has no newer release, and reopen them '
                             'when a fix the advisory names is published.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('There is no approver: the application accepts the risk on its own, and a single sweep '
                                     'can accept many findings at once. Turning the switch off stops new acceptances only; '
                                     'the ones already made are still rechecked daily and end when a fix is published.')),
    SettingSpec('NO_FIX_EVIDENCE_MAX_AGE_DAYS', 'int', 14, NO_FIX_PAGE, lazy_gettext('Evidence maximum age (days)'),
                lazy_gettext('How long an acceptance may go without a confirming check, while its checks keep failing, before it is handed to the review queue.'), minimum=1, maximum=365),
    SettingSpec('NO_FIX_RECHECK_INTERVAL_DAYS', 'int', 1, NO_FIX_PAGE, lazy_gettext('Recheck interval (days)'),
                lazy_gettext('Days between upstream rechecks of an accepted finding.'), minimum=1, maximum=90),
    SettingSpec('NO_FIX_TARGET_BRANCH_POLICY', 'enum', 'advisory_scoped', NO_FIX_PAGE, lazy_gettext('Fix target policy'),
                lazy_gettext('Which upstream releases count as the fix for an installed version.'),
                choices=('advisory_scoped', 'same_release_line', 'manual'),
                choice_labels={'advisory_scoped': lazy_gettext('Any release line the advisory covers'),
                               'same_release_line': lazy_gettext('Same major.minor line only'),
                               'manual': lazy_gettext('Never decide automatically')}),
    SettingSpec('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES', 'bool', False, NO_FIX_PAGE, lazy_gettext('Trust local advisory ranges'),
                lazy_gettext('Accept "names no patched version" from the locally synced advisory ranges alone.'), edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Relaxes risk acceptance: a finding can be accepted on the local feed\'s version ranges '
                        'without a registry check. Off until ADV-10 has measured those ranges.')),
    SettingSpec('NO_FIX_LEGACY_REVALIDATION_ENABLED', 'bool', False, NO_FIX_PAGE, lazy_gettext('Revalidate legacy acceptances'),
                lazy_gettext('Re-check, in small daily slices, the acceptances made under the old "no newer release" rule.')),
    SettingSpec('NO_FIX_BACKOFF_CAP_DAYS', 'int', 30, NO_FIX_PAGE, lazy_gettext('Backoff cap (days)'),
                lazy_gettext('Longest wait between retries of an unresolved check. At least the unknown-retry days.'),
                minimum=1, maximum=365, advanced=True),
    SettingSpec('NO_FIX_CATCHUP_PAGE_SIZE', 'int', 1000, NO_FIX_PAGE, lazy_gettext('Catch-up page size'),
                lazy_gettext('Findings the daily sweep picks up per page.'), minimum=10, maximum=20000, advanced=True),
    SettingSpec('NO_FIX_INELIGIBLE_RETRY_DAYS', 'int', 7, NO_FIX_PAGE, lazy_gettext('Ineligible retry (days)'),
                lazy_gettext('Days before an ineligible finding is looked at again.'), minimum=1, maximum=365, advanced=True),
    # NOFIX-BOUNDS-01 (0.8.27): `NO_FIX_INELIGIBLE_RETRY_LIMIT`, `NO_FIX_RECHECK_ROW_LIMIT` and
    # `NO_FIX_UNKNOWN_RETRY_LIMIT` are gone. A night is bounded by its reading time and its new acceptances
    # (constants in services/no_fix_auto_ra_service.py), and rows are taken in pages; a per-slice row count
    # contradicted the cadence settings. A value still stored under one of those keys is read by nothing and shown
    # nowhere (the settings page draws registered keys only), so it is left in place (no migration).
    SettingSpec('NO_FIX_ROUTE_REQUEUE_LIMIT', 'int', 2000, NO_FIX_PAGE, lazy_gettext('Route requeue limit'),
                lazy_gettext('Findings requeued at once when a package registry route changes.'),
                minimum=10, maximum=100000, advanced=True),
    SettingSpec('NO_FIX_UNKNOWN_RETRY_DAYS', 'int', 7, NO_FIX_PAGE, lazy_gettext('Unknown retry (days)'),
                lazy_gettext('First wait before retrying a check that could not decide.'), minimum=1, maximum=365, advanced=True),
)

SCANS_IMPORT_PAGE = ('scans', 'Import and stream identity')
_MB = 1024 * 1024

_SPECS += (
    # --- C. Scans / Import and stream identity ------------------------------------------------------------------
    SettingSpec('SCAN_IMPORT_MAX_BYTES', 'int', 256 * _MB, SCANS_IMPORT_PAGE, lazy_gettext('Largest report accepted'),
                lazy_gettext('An upload above this is refused before it is parsed.'), minimum=_MB, maximum=1024 * _MB,
                edit_role=ADMIN, scale=_MB, unit='MB'),
    SettingSpec('SCAN_IMPORT_MAX_FINDINGS', 'int', 50000, SCANS_IMPORT_PAGE, lazy_gettext('Most findings per report'),
                lazy_gettext('A report with more is refused rather than truncated.'), minimum=100, maximum=1000000,
                edit_role=ADMIN),
    SettingSpec('IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE', 'bool', True, SCANS_IMPORT_PAGE,
                lazy_gettext('Close old findings only when the run order is known'),
                lazy_gettext('Without a build id, an import closes old findings only when it is provably the newest run.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Turning this off lets imports whose order is unknown (two on the same day, no build id) '
                        'close findings that a later run still reports.')),
    SettingSpec('IMPORT_V3_ARRIVAL_ORDERING', 'bool', True, SCANS_IMPORT_PAGE, lazy_gettext('v3: order runs by arrival'),
                lazy_gettext('A v3 stream without a build id is ordered by when its imports arrived. Off puts v3 under the '
                'strict rule above.'), edit_role=ADMIN),
    SettingSpec('SCAN_STREAM_AUTO_ADOPT_ENABLED', 'bool', True, SCANS_IMPORT_PAGE, lazy_gettext('Adopt renamed streams'),
                lazy_gettext('An orphaned stream whose findings a new stream clearly continues is moved onto it.'),
                edit_role=ADMIN),
    SettingSpec('SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP', 'float', 0.5, SCANS_IMPORT_PAGE,
                lazy_gettext('Adoption: minimum finding overlap'), lazy_gettext('Share of the orphan\'s findings the new stream must report.'),
                minimum=0.1, maximum=1.0, edit_role=ADMIN),
    # stream-10 (K2): one number for "this stream has stopped", read by adoption at import time and by the daily close.
    SettingSpec('SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS', 'int', 3, SCANS_IMPORT_PAGE,
                lazy_gettext('Stream presumed stopped after: successor runs'),
                lazy_gettext('Runs a newer stream under the same environment and scan tool must make after an older '
                             'stream\'s last import before the older one counts as stopped. Adoption at import time '
                             'and the daily close both wait for it; runs with an invalid or incomplete report do not '
                             'count for either.'), minimum=1, maximum=30, edit_role=ADMIN),
    SettingSpec('SCAN_STREAM_AUTO_CLOSE_ENABLED', 'bool', True, SCANS_IMPORT_PAGE, lazy_gettext('Close orphaned streams'),
                lazy_gettext('Findings of a stream no pipeline imports any more are closed when no successor adopts '
                             'them and a newer stream has run as often as set above. Independent of the adoption '
                             'switch.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Closes the findings of orphaned streams nobody adopted. Off leaves them open for a person '
                        'on /config/scan-streams.')),
)

RUNNER_PAGE = ('scans', 'Runner')
RESOURCES_PAGE = ('scans', 'Runner resources')
_GI = 1024      # MiB

_SPECS += (
    # --- D. Scans / Runner (admin) -------------------------------------------------------------------------------
    # The agent image moved here from SETTINGS_META: its pair rule with the digest needs the registry's save.
    SettingSpec('MANUAL_SCAN_AGENT_IMAGE', 'image_ref', 'secops-center/scan-runner:1.0.0', RUNNER_PAGE,
                lazy_gettext('Runner image'), lazy_gettext('One immutable reference ending in @sha256:..., or a tag with the digest below.'),
                edit_role=ADMIN, effect='next_job'),
    SettingSpec('MANUAL_SCAN_AGENT_IMAGE_DIGEST', 'image_digest', '', RUNNER_PAGE, lazy_gettext('Runner image digest'),
                lazy_gettext('Only for an image given by tag; ignored while the image carries its own @sha256 digest.'),
                edit_role=ADMIN, effect='next_job'),
    SettingSpec('MANUAL_SCAN_MAX_CONCURRENT_JOBS', 'int', 2, RUNNER_PAGE, lazy_gettext('Scans running at once'),
                minimum=1, maximum=50, edit_role=ADMIN),
    SettingSpec('MANUAL_SCAN_QUEUE_LIMIT', 'int', 20, RUNNER_PAGE, lazy_gettext('Queued scans at most'),
                minimum=1, maximum=1000, edit_role=ADMIN),
    # RUNNER-01 (plan 5.2): one path hands out scans at a time. A change applies to the next scan handed out; a scan
    # already running ends on the path it started on.
    SettingSpec('MANUAL_SCAN_DISPATCH_MODE', 'enum', 'direct', RUNNER_PAGE, lazy_gettext('Scan dispatch'),
                lazy_gettext('Direct: this application starts each scan as a Kubernetes Job. Runners: registered scan '
                             'runners fetch the scans, and this application starts none itself.'),
                choices=('direct', 'runner'),
                choice_labels={'direct': lazy_gettext('Direct (Kubernetes Job)'),
                               'runner': lazy_gettext('Scan runners')},
                edit_role=ADMIN, effect='next_job'),
    SettingSpec('MANUAL_SCAN_DEFAULT_BRANCH', 'git_ref', 'main', RUNNER_PAGE, lazy_gettext('Default branch'),
                lazy_gettext('The ref the run form proposes.'), edit_role=ADMIN, effect='next_job'),
    SettingSpec('MANUAL_SCAN_SERVICE_ACCOUNT', 'dns_label', 'scan-runner', RUNNER_PAGE, lazy_gettext('Runner service account'),
                lazy_gettext('Must exist in the runner namespace with its RBAC.'), edit_role=ADMIN, effect='next_job'),
    SettingSpec('MANUAL_SCAN_LOG_RETENTION_DAYS', 'int', 30, RUNNER_PAGE, lazy_gettext('Runner log retention (days)'),
                minimum=1, maximum=365, edit_role=ADMIN),
    SettingSpec('MANUAL_SCAN_REPORT_RETENTION_DAYS', 'int', 30, RUNNER_PAGE, lazy_gettext('Report retention (days)'),
                minimum=1, maximum=365, edit_role=ADMIN),
    SettingSpec('MANUAL_SCAN_JOB_TIMEOUT_MINUTES', 'int', 60, RUNNER_PAGE, lazy_gettext('Job timeout (minutes)'),
                minimum=5, maximum=1440, edit_role=ADMIN, effect='next_job', advanced=True),
    SettingSpec('MANUAL_SCAN_LEASE_SECONDS', 'int', 300, RUNNER_PAGE, lazy_gettext('Dispatch lease (seconds)'),
                minimum=30, maximum=3600, edit_role=ADMIN, advanced=True),
    SettingSpec('MANUAL_SCAN_MAX_ATTEMPTS', 'int', 2, RUNNER_PAGE, lazy_gettext('Attempts per scan'),
                minimum=1, maximum=10, edit_role=ADMIN, advanced=True),
    SettingSpec('MANUAL_SCAN_CALLBACK_GRACE_MINUTES', 'int', 10, RUNNER_PAGE, lazy_gettext('Report grace period (minutes)'),
                lazy_gettext('How long a finished pod may take to deliver its report.'), minimum=1, maximum=1440,
                edit_role=ADMIN, advanced=True),
    SettingSpec('MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS', 'int', 120, RUNNER_PAGE, lazy_gettext('Reconcile interval (seconds)'),
                minimum=30, maximum=3600, edit_role=ADMIN, advanced=True),
    SettingSpec('MANUAL_SCAN_REPORT_MAX_BYTES', 'int', 64 * _MB, RUNNER_PAGE, lazy_gettext('Largest runner report'),
                lazy_gettext('At most the largest report an import accepts.'), minimum=_MB, maximum=1024 * _MB,
                edit_role=ADMIN, advanced=True, scale=_MB, unit='MB'),
    SettingSpec('MANUAL_SCAN_TMP_SIZE_LIMIT', 'k8s_quantity', '2Gi', RUNNER_PAGE, lazy_gettext('/tmp size limit'),
                lazy_gettext('Holds the scanner cache; Trivy\'s database alone is over 1 GiB (512Mi failed every scan).'),
                minimum=512, maximum=50 * _GI, edit_role=ADMIN, effect='next_job', advanced=True),
    SettingSpec('MANUAL_SCAN_WORKSPACE_SIZE_LIMIT', 'k8s_quantity', '2Gi', RUNNER_PAGE, lazy_gettext('Workspace size limit'),
                minimum=512, maximum=50 * _GI, edit_role=ADMIN, effect='next_job', advanced=True),
    # Manual scan 07-2: the build sandbox that resolves Maven and Gradle dependencies before Dependency-Check. Its own
    # image (S1 = 1), pinned like the runner's, frozen with each scan; empty keeps build-required SCA from being
    # switched on. Its `/build` volume holds a copy of the source, the resolved jars and the build tools' caches.
    SettingSpec('MANUAL_SCAN_BUILD_IMAGE', 'image_ref', '', RUNNER_PAGE, lazy_gettext('Build sandbox image'),
                lazy_gettext('One immutable reference ending in @sha256:... of the scan-build-sandbox image, which '
                             'resolves Maven and Gradle dependencies for Dependency-Check. Empty: build-required SCA '
                             'cannot be switched on.'),
                edit_role=ADMIN, effect='next_job'),
    SettingSpec('MANUAL_SCAN_BUILD_SIZE_LIMIT', 'k8s_quantity', '4Gi', RUNNER_PAGE, lazy_gettext('Build volume size limit'),
                lazy_gettext('Holds the build sandbox\'s copy of the source and the resolved dependencies; raise it for '
                             'large monorepos.'),
                minimum=512, maximum=50 * _GI, edit_role=ADMIN, effect='next_job', advanced=True),
    # ZAP-IMAGE-UI-01 (owner decision 2026-10-25, 0.9.2.1): the one per-scanner image that is a page choice. Platform DAST
    # runs ZAP from its own container image, pinned by digest like the runner's; empty keeps platform DAST off. Every other
    # per-scanner image (MANUAL_SCAN_IMAGE__<SCANNER>) stays deploy configuration (setting_key_policy.ENV_ONLY).
    SettingSpec('MANUAL_SCAN_IMAGE__ZAP', 'image_ref', '', RUNNER_PAGE, lazy_gettext('ZAP image'),
                lazy_gettext('ZAP image for platform DAST scans, pinned by digest: one immutable reference ending in '
                             '@sha256:..., or a tag with the digest below. Empty: platform DAST stays off. ZAP must '
                             'also be listed in the enabled scanners.'),
                edit_role=ADMIN, effect='next_job'),
    SettingSpec('MANUAL_SCAN_IMAGE_DIGEST__ZAP', 'image_digest', '', RUNNER_PAGE, lazy_gettext('ZAP image digest'),
                lazy_gettext('Only for a ZAP image given by tag; ignored while the image carries its own @sha256 digest.'),
                edit_role=ADMIN, effect='next_job'),
    # AIR-04: the Semgrep Registry's rules may not be shipped in our image (Semgrep Rules License v1.0), so a scan
    # without registry access reads rules the installation mounts itself. Set once, with the volume.
    SettingSpec('MANUAL_SCAN_SEMGREP_RULES_VOLUME', 'k8s_volume_ref', '', RUNNER_PAGE, lazy_gettext('Local Semgrep rules'),
                lazy_gettext('configmap/<name> or pvc/<name> in the runner namespace, holding Semgrep rule files. When set, '
                             'Semgrep reads these rules, read-only, together with the bundled open rules unless a scan '
                             'leaves them out, and never contacts the Semgrep Registry. Empty: Semgrep runs the bundled open rules, '
                             'or the Registry packs once Semgrep Registry rules is on. See docs/semgrep-rules.md.'),
                edit_role=ADMIN, effect='next_job', advanced=True),
    # PROD-02-F2-4 (user decision F24 a, 2026-10-11): the default Semgrep rules are the MIT rules the runner image
    # carries. The Registry's packs (p/default and the rest) run only when an administrator turns this on.
    SettingSpec('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED', 'bool', False, RUNNER_PAGE,
                lazy_gettext('Semgrep Registry rules'),
                lazy_gettext('Off (default): Semgrep runs only the open-licensed rules bundled in the scan runner image, '
                             'and a Registry pack (p/default, p/security-audit, a URL) written in the Semgrep rule set '
                             'setting is not used. On: Semgrep may fetch the packs named in that setting from semgrep.dev '
                             'at scan time; with that setting empty it runs p/default.'),
                edit_role=ADMIN, effect='next_job', confirm=True,
                warning=lazy_gettext('The Semgrep Registry rules are under the Semgrep Rules License v1.0: your organization '
                                     'may use them only for its own internal business purposes, and they may not be '
                                     'redistributed or offered to others as a service. Turning this on is your '
                                     'organization\'s choice to accept that licence.')),
    # AIR-06: the one switch for Trivy and OSV-Scanner offline, with the databases it needs. A claim only: a ConfigMap
    # holds 1 MiB and the Trivy database is hundreds of MB.
    SettingSpec('MANUAL_SCAN_SCANNER_DB_VOLUME', 'k8s_pvc_ref', '', RUNNER_PAGE, lazy_gettext('Offline scanner databases'),
                lazy_gettext('pvc/<name> in the runner namespace (for example pvc/scanner-db) with trivy/db, trivy/java-db, '
                             'osv/osv-scalibr/<ecosystem>/all.zip and, for Dependency-Check in feed mode, depcheck/. When '
                             'set, a scan mounts only those directories, read-only, and does not download databases '
                             '(Trivy runs with --skip-db-update); keeping them current is the installation\'s job. '
                             'Empty: the scanners download them at scan time.'),
                edit_role=ADMIN, effect='next_job', advanced=True),
    # INT-09 part 6: the name of a Secret the installation creates in the runner namespace, and the only thing the
    # application knows about the feed credential on the runner side. It never copies the licence key into it.
    # INT-08 part 4 (K7 a): a docker config Secret, mounted as a file into the filesystem Trivy container only.
    SettingSpec('MANUAL_SCAN_FEED_CREDENTIAL_SECRET', 'k8s_name', '', RUNNER_PAGE,
                lazy_gettext('Feed credential Secret'),
                lazy_gettext('Name of a kubernetes.io/dockerconfigjson Secret in the runner namespace that logs in to '
                             'the intel feed\'s registry with the feed licence key (docs/feed-registry-setup.md). '
                             'While the intel feed is on and the Trivy database mirror is on the feed\'s address, '
                             'Trivy reads it as a mounted file. The application never copies the feed licence key '
                             'into a Secret: the installation creates it. Empty: Trivy sends no credential.'),
                edit_role=ADMIN, effect='next_job', advanced=True),
    # INT-08 part 4 (K10 a): Trivy's --timeout. Its database download counts against it, and the Java database is
    # about 1 GB; empty keeps Trivy's default, so nothing changes until an administrator sets it.
    SettingSpec('MANUAL_SCAN_TRIVY_TIMEOUT', 'duration', '', RUNNER_PAGE, lazy_gettext('Trivy timeout'),
                lazy_gettext('How long one Trivy scan may take, its database download included, such as 15m or 1h. '
                             'Empty: Trivy\'s default of 5 minutes.'),
                minimum=60, maximum=24 * 3600, edit_role=ADMIN, effect='next_job', advanced=True),
    # MS-PUBLIC-01 (owner decisions AK1 a, AK2 a, 2026-12-21): the hosts are a constant (connections.PUBLIC_SCAN_HOSTS),
    # never a setting; off in code, the Docker Compose installation turns it on in its environment. The old name
    # MANUAL_SCAN_ALLOW_ANONYMOUS_CLONE is not read: a row left in a database would open this without anybody choosing.
    SettingSpec('MANUAL_SCAN_PUBLIC_CLONE_ENABLED', 'bool', False, RUNNER_PAGE,
                lazy_gettext('Scan public repositories without a token'),
                lazy_gettext('A repository on github.com or gitlab.com is read and cloned without a credential when its '
                             'host has no connection. The dashboard then asks that host\'s public API for the branch and '
                             'the file list.'),
                edit_role=ADMIN, effect='next_job'),
)

#: The scanners with a runner adapter (k8s_scan_job_service.SCANNER_ARGV_BUILDERS; a test holds them equal).
RUNNER_SCANNERS = ('Trivy', 'Semgrep', 'OSV-Scanner', 'Syft', 'Dependency-Check', 'Trivy Image', 'Gitleaks', 'Grype',
                   'ZAP')
#: (field, type, default, maximum) of MANUAL_SCAN_RESOURCES__{scanner}__{field} (user decision 3: CPU 8,
#: memory and disk 16Gi).
RESOURCE_FIELDS = (
    ('CPU_REQUEST', 'k8s_cpu', '200m', 8000), ('CPU_LIMIT', 'k8s_cpu', '2', 8000),
    ('MEMORY_REQUEST', 'k8s_quantity', '512Mi', 16 * _GI), ('MEMORY_LIMIT', 'k8s_quantity', '4Gi', 16 * _GI),
    ('STORAGE_REQUEST', 'k8s_quantity', '1Gi', 16 * _GI), ('STORAGE_LIMIT', 'k8s_quantity', '4Gi', 16 * _GI),
)


#: DAST-20-B (plan 2.1): a scanner whose defaults differ from RESOURCE_FIELDS'. ZAP's zap.sh sizes the Java heap from the
#: cgroup limit, so a 3 GiB limit gives a heap of about 768 MB, enough for a baseline of a few thousand URLs.
#: MS-GRYPE-01: Grype's vulnerability database is 3.5 GiB unpacked (measured 2026-12-11) and is written into its own
#: emptyDir (`k8s_scan_job_service.GRYPE_DB_SIZE_LIMIT`), so its ephemeral-storage request and limit are higher than the
#: common 1Gi and 4Gi: a pod's storage limit is what the kubelet evicts on, and it counts every emptyDir of the pod.
SCANNER_RESOURCE_DEFAULTS = {
    'Grype': {'STORAGE_REQUEST': '4Gi', 'STORAGE_LIMIT': '8Gi'},
    'ZAP': {'CPU_REQUEST': '1', 'CPU_LIMIT': '2', 'MEMORY_REQUEST': '1Gi', 'MEMORY_LIMIT': '3Gi',
            'STORAGE_REQUEST': '1Gi', 'STORAGE_LIMIT': '2Gi'},
}


#: Manual scan 07-2: the build sandbox's container has a row of its own in the resource table. It is not a scanner (no
#: runner adapter), so it is not in RUNNER_SCANNERS; its keys are MANUAL_SCAN_RESOURCES__BUILD_SANDBOX__*, and its
#: defaults are its own (plan section 1.6: a JVM build needs more memory and disk than a scanner).
BUILD_SANDBOX_RESOURCE_ROW = 'Build Sandbox'
BUILD_SANDBOX_RESOURCE_DEFAULTS = {'CPU_REQUEST': '500m', 'CPU_LIMIT': '2', 'MEMORY_REQUEST': '1Gi',
                                   'MEMORY_LIMIT': '4Gi', 'STORAGE_REQUEST': '2Gi', 'STORAGE_LIMIT': '8Gi'}
#: The rows of the resource table: every scanner with a runner adapter, then the build sandbox.
RESOURCE_ROWS = RUNNER_SCANNERS + (BUILD_SANDBOX_RESOURCE_ROW,)
_RESOURCE_KEY_NAMES = {BUILD_SANDBOX_RESOURCE_ROW: 'BUILD_SANDBOX'}


def resource_key(scanner, field_name) -> str:
    """The key the runner reads first for this scanner (or the build sandbox) and field
    (`k8s_scan_job_service._scanner_resources`)."""
    return f'MANUAL_SCAN_RESOURCES__{_RESOURCE_KEY_NAMES.get(scanner, scanner.upper())}__{field_name}'


#: A label with a value in it, translated each time it is turned into text (I18N-09). Not a flask_babel lazy string:
#: that one has `__html__`, so Jinja would print it unescaped (docs/i18n.md, "No parameters in a lazy string").
_ShownLabel = ShownText


#: I18N-05: each resource field's label, one msgid per field with the scanner as a variable (an f-string label cannot
#: be extracted for translation).
RESOURCE_FIELD_LABELS = {
    'CPU_REQUEST': lambda scanner: _ShownLabel(lambda: gettext('%(scanner)s CPU request', scanner=scanner)),
    'CPU_LIMIT': lambda scanner: _ShownLabel(lambda: gettext('%(scanner)s CPU limit', scanner=scanner)),
    'MEMORY_REQUEST': lambda scanner: _ShownLabel(lambda: gettext('%(scanner)s memory request', scanner=scanner)),
    'MEMORY_LIMIT': lambda scanner: _ShownLabel(lambda: gettext('%(scanner)s memory limit', scanner=scanner)),
    'STORAGE_REQUEST': lambda scanner: _ShownLabel(lambda: gettext('%(scanner)s storage request', scanner=scanner)),
    'STORAGE_LIMIT': lambda scanner: _ShownLabel(lambda: gettext('%(scanner)s storage limit', scanner=scanner)),
}

_SPECS += tuple(
    SettingSpec(resource_key(scanner, name), kind,
                BUILD_SANDBOX_RESOURCE_DEFAULTS[name] if scanner == BUILD_SANDBOX_RESOURCE_ROW
                else (SCANNER_RESOURCE_DEFAULTS.get(scanner) or {}).get(name, default),
                RESOURCES_PAGE, RESOURCE_FIELD_LABELS[name](scanner),
                minimum=10 if kind == 'k8s_cpu' else 64, maximum=maximum, edit_role=ADMIN, effect='next_job')
    for scanner in RESOURCE_ROWS for name, kind, default, maximum in RESOURCE_FIELDS)

AI_LIMITS_PAGE = ('ai-review', 'Limits')

_SPECS += (
    # --- E. AI Review / Limits (security_config; prompt logging admin only) --------------------------------------
    SettingSpec('AI_REVIEW_DAILY_TOKEN_BUDGET', 'int', 0, AI_LIMITS_PAGE, lazy_gettext('Daily token budget'),
                lazy_gettext('Tokens all reviews may use per day (UTC); 0 means no limit.'), minimum=0, maximum=1_000_000_000),
    SettingSpec('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET', 'int', 0, AI_LIMITS_PAGE, lazy_gettext('Daily token budget per project'),
                lazy_gettext('Tokens one project\'s reviews may use per day; 0 means no limit. At most the daily budget.'),
                minimum=0, maximum=1_000_000_000),
    SettingSpec('AI_REVIEW_CACHE_TTL_SECONDS', 'int', 3600, AI_LIMITS_PAGE, lazy_gettext('Answer cache lifetime (seconds)'),
                lazy_gettext('How long an identical review reuses a stored answer. 0 keeps answers without expiry.'),
                minimum=0, maximum=604800),
    SettingSpec('AI_REVIEW_MAX_CODE_CHARS', 'int', 40000, AI_LIMITS_PAGE, lazy_gettext('Source code in a prompt (characters)'),
                minimum=1000, maximum=400000),
    SettingSpec('AI_REVIEW_MAX_DESCRIPTION_CHARS', 'int', 3000, AI_LIMITS_PAGE,
                lazy_gettext('Finding description in a prompt (characters)'), minimum=200, maximum=100000),
    SettingSpec('AI_REVIEW_MAX_NOTE_CHARS', 'int', 4000, AI_LIMITS_PAGE, lazy_gettext('Analyst note in a prompt (characters)'),
                minimum=200, maximum=100000),
    SettingSpec('AI_REVIEW_MAX_PROMPT_CHARS', 'int', 60000, AI_LIMITS_PAGE, lazy_gettext('Whole prompt (characters)'),
                lazy_gettext('The final cap on the assembled prompt.'), minimum=5000, maximum=800000),
    SettingSpec('AI_REVIEW_LOG_PROMPTS', 'bool', False, AI_LIMITS_PAGE, lazy_gettext('Write prompts to the log'),
                lazy_gettext('For debugging a provider.'), edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Prompts contain source code and finding details; they will be written to the application '
                        'log, and from there to wherever the log is shipped.')),
    SettingSpec('AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS', 'int', 120, AI_LIMITS_PAGE,
                lazy_gettext('Single-flight lease (seconds)'), lazy_gettext('How long one worker owns an identical in-flight review.'),
                minimum=10, maximum=3600, advanced=True),
    SettingSpec('AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS', 'int', 60, AI_LIMITS_PAGE, lazy_gettext('Single-flight wait (seconds)'),
                lazy_gettext('How long another worker waits for that answer before making its own call. At most the lease.'),
                minimum=0, maximum=3600, advanced=True),
)

INTEL_SOURCES_PAGE = ('threat-intel', 'Sources and threshold')

_SPECS += (
    # --- B. Threat Intel / sources and threshold (security_config) ------------------------------------------------
    # The daily-fetch switch, first in its section (the Threat Intel page used to save it with its own form). The
    # time comes from the timetable: the first step of the threat intel chain (OPS-02 R15; the label said 06:00 when
    # the job ran at 08:30).
    SettingSpec('VULN_INTEL_AUTO_FETCH_ENABLED', 'bool', False, INTEL_SOURCES_PAGE,
                _ShownLabel(lambda: gettext('Fetch EPSS and KEV daily (%(time)s)', time=clock('intel_chain_job'))),
                lazy_gettext('Requires outbound internet access to FIRST.org and CISA. Leave disabled for air-gapped '
                             'deployments — use the manual upload below instead. Skipped while the intel feed is on, '
                             'which carries the same data; the Fetch now buttons still work.')),
    # The address FIRST documents (https://www.first.org/epss/data). It answers one redirect, to the day's file; the
    # old epss.cyentia.com address answered 301 to this host first, then the same redirect.
    SettingSpec('VULN_INTEL_EPSS_URL', 'url', 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
                INTEL_SOURCES_PAGE, lazy_gettext('EPSS feed URL'),
                lazy_gettext('Where the daily fetch downloads EPSS scores. An internal mirror may use http.')),
    SettingSpec('VULN_INTEL_KEV_URL', 'url',
                'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                INTEL_SOURCES_PAGE, lazy_gettext('CISA KEV catalog URL')),
    SettingSpec('EPSS_THRESHOLD', 'float', 0.1, INTEL_SOURCES_PAGE, lazy_gettext('High EPSS threshold'),
                lazy_gettext('EPSS probability (0–1) from which a finding counts as "high EPSS" in filters, the finding page and '
                'new metrics snapshots. Priority scores do not read it, so nothing is recomputed.'),
                minimum=0.0, maximum=1.0, invalidates=('threat_intel:epss_threshold',)),
)

INTEL_FEED_PAGE = ('threat-intel', 'Intel feed')
#: The longest licence key: the download client's own limit (services/intel_feed_client.is_licence_key).
LICENCE_KEY_MAX_LENGTH = 512
#: The shared-cache key of "is the feed on, and since when were its settings saved" (services/intel_feed_client.
#: ENABLED_CACHE_KEY, which tests/test_int_03_licence_effects.py holds equal to this): the band on every page reads
#: it, so the three settings it is made of drop it when saved or reset. A literal, not an import: the client brings
#: in the HTTP stack and the feed's apply code, which loading the registry should not (`_intel_feed_address` imports
#: it only when it runs).
INTEL_FEED_ENABLED_CACHE_KEYS = ('intel_feed:enabled',)

_SPECS += (
    # --- INT-03 part 2. Threat Intel / Intel feed, drawn inside the Intel feed card (plan, section 4; K11) --------
    # The daily download (part 5) is the first step of the nightly threat intel chain, so the time in the label is
    # the chain's (OPS-02 R15). A security admin may turn it; the address and the key are an admin's.
    SettingSpec('INTEL_FEED_ENABLED', 'bool', False, INTEL_FEED_PAGE,
                _ShownLabel(lambda: gettext('Download the intel feed daily (%(time)s)', time=clock('intel_chain_job'))),
                lazy_gettext('The first step of the nightly threat intel chain: the licence is renewed from the feed '
                             'service and the newest signed package is downloaded and applied. Needs the feed service '
                             'address and licence key below, and https access to that service. While it is on, the '
                             'daily EPSS, KEV and OSV downloads are skipped; the Fetch now buttons still work.'),
                effect='next_job', invalidates=INTEL_FEED_ENABLED_CACHE_KEYS),
    # Empty until INT-05 names the feed service's address (a release then makes it the default). https only, by a
    # rule below; a value from the environment is held to the client's own check before any request.
    SettingSpec('INTEL_FEED_URL', 'url', '', INTEL_FEED_PAGE, lazy_gettext('Feed service address'),
                lazy_gettext('The https address of the intel feed service. Empty: the feed is not configured.'),
                edit_role=ADMIN, effect='next_job', invalidates=INTEL_FEED_ENABLED_CACHE_KEYS),
    # Write-only. It may come from the environment instead (a Kubernetes secret). Its form is the client's bearer
    # token, by a rule below.
    SettingSpec('INTEL_FEED_LICENCE_KEY', 'secret', '', INTEL_FEED_PAGE, lazy_gettext('Licence key'),
                lazy_gettext('The key the feed service knows this installation by. It can also come from the '
                             'environment, for example from a Kubernetes secret.'),
                maximum=LICENCE_KEY_MAX_LENGTH, edit_role=ADMIN, effect='next_job',
                invalidates=INTEL_FEED_ENABLED_CACHE_KEYS),
)

# --- The Advisory tab (organizer, 2026-09-30): everything advisory in one place -----------------------------------
ADVISORY_DATA_PAGE = ('advisory', 'Advisory data')
ADVISORY_CONTENT_PAGE = ('advisory', 'Package matching and content check')
#: The OSV ecosystems the advisory sync can fetch, and its default: all of them (ADV-20; services/advisory_ecosystems.py
#: holds the one list).
from services.advisory_ecosystems import OSV_ECOSYSTEMS as ADVISORY_ECOSYSTEMS  # noqa: E402

_SPECS += (
    # The second step of the threat intel chain, when the first one ends (OPS-02 S1, R3).
    SettingSpec('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'bool', False, ADVISORY_DATA_PAGE,
                _ShownLabel(lambda: gettext('Sync OSV and GitHub advisories daily (after the %(time)s EPSS and KEV '
                                            'download)', time=clock('intel_chain_job'))),
                lazy_gettext('Needs outbound access to the OSV bucket or its mirror. Off: use Upload below. Skipped '
                             'while the intel feed is on, which carries the same advisories.')),
    # INT-03 (K11): the intel feed has no ecosystem setting of its own; it applies, and will download, these.
    SettingSpec('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'multi', ','.join(ADVISORY_ECOSYSTEMS), ADVISORY_DATA_PAGE,
                lazy_gettext('Ecosystems to sync'),
                lazy_gettext("Each is one OSV dump; npm's is by far the largest. The intel feed follows the same list "
                             'and leaves the other ecosystems out.'),
                choices=ADVISORY_ECOSYSTEMS),
    SettingSpec('VULN_INTEL_OSV_BASE_URL', 'url', 'https://osv-vulnerabilities.storage.googleapis.com',
                ADVISORY_DATA_PAGE, lazy_gettext('OSV bucket base URL'),
                lazy_gettext('The sync reads <base>/<ecosystem>/all.zip; an internal mirror may use http.')),
    SettingSpec('ADV_CONTENT_CHECK_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE, lazy_gettext('Check package content'),
                lazy_gettext("Compare the finding's artifact with the advisory package's code, from the content already "
                   'indexed and the configured package registry profiles. Downloading from Maven Central, PyPI and npm '
                   'is the next switch. Off leaves every result "not checked".')),
    # ADV-15: the only part of the content check that leaves the network (user decision K1 = A, 2026-09-30).
    SettingSpec('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext('Download packages from public registries'),
                lazy_gettext('When no stored index and no registry profile has a package, download it from Maven Central, '
                   'PyPI or npm to compare. Needs outbound access. Off: such a package stays undecided and nothing '
                   'closes on it. Does nothing while the intel feed is on: the feed data and your registry profiles '
                   'replace it.')),
    SettingSpec('ADV_CONTENT_AUTO_DISMISS_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext("Mark false positive when the artifact carries none of the advisory package's code"),
                lazy_gettext('Never a KEV or urgent finding. Turning it off does not freeze what it closed: a finding whose '
                   'content result changes is reopened.'), edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Marks findings false positive automatically, possibly thousands at once.'),
                confirm_text='services.advisory_content_service:auto_dismiss_confirmation'),
    # ADV-14 phase 5 (user decision 2026-10-04, K1 = a): the nightly job, an import and Retroactive actions open them.
    SettingSpec('ADV_DERIVED_FINDINGS_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext('Open derived findings on the package the advisory names'),
                lazy_gettext('When a scanner reports a CVE on the wrong package and the package the advisory names is in '
                   'the same scan at an affected version, open a finding on that package (Relocated risk page). Also, '
                   'when the advisory content check closed a finding because the package the advisory names is in no '
                   'scan of the project, open a finding on that package in the closed finding\'s group, at its '
                   'version, so the CVE does not disappear (at most 100 of these per night). Turning it off stops new ones: the existing ones stay '
                   'open and still close when their package is upgraded. Withdraw them on the Relocated risk page.'), edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Opens findings automatically, and lets the package content check close the findings '
                                     'on the wrong package they replace.'),
                confirm_text='services.derived_finding_service:enable_confirmation'),
    # ADV-25 (user decision 2026-10-04, option d): next to ADV-13's switch. The first run goes through Retroactive
    # actions (preview, typed count, undo); the switch lets the nightly run and imports close what comes after.
    SettingSpec('OS_KERNEL_HEADER_AUTO_FP_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext('Mark kernel CVEs on linux-libc-dev in container images false positive'),
                lazy_gettext('Trivy reports kernel CVEs on linux-libc-dev, which holds only the kernel headers; a '
                   'container runs on its host\'s kernel. Only Trivy container image scans with no kernel package '
                   'in the same scan, never a KEV or urgent finding, never against a person\'s decision. Run it on '
                   'the existing findings from Retroactive actions first.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Marks findings false positive automatically, possibly thousands at once. '
                                     'Turning it off reopens what it marked, at the next nightly run.'),
                confirm_text='services.kernel_header_fp_service:switch_confirmation'),
    # ADV-29 (user decision 2026-10-18, K1 a): next to ADV-25's. Off by default and until the first run has gone through
    # Retroactive actions (preview, typed count, undo); then the switch lets the nightly run and imports close what
    # comes after, and turning it off reopens what it closed (K6).
    SettingSpec('ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext("Mark false positive when a CVE's advisories name only other ecosystems' packages "
                             "(Dependency-Check)"),
                lazy_gettext('Dependency-Check matched the CVE to this package by an NVD CPE name while every advisory '
                             'of the CVE names packages of other ecosystems. Only Dependency-Check findings; never when '
                             "npm is the named ecosystem, never a KEV, urgent or Critical finding, never when the named "
                             "package's risk would be left untracked, never against a person's decision. Run it on the "
                             'existing findings from Retroactive actions first.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Marks findings false positive automatically. Turning it off reopens what it '
                                     'marked, at the next nightly run.'),
                confirm_text='services.cross_ecosystem_fp_service:switch_confirmation'),
    # CPE-EXTRAS-02 (owner decision 2026-10-19): next to ADV-29's. Off by default and until the first run has gone
    # through Retroactive actions (preview, typed count, undo); then the nightly run (right after the CPE check) closes
    # what comes after, and turning it off reopens what it closed.
    SettingSpec('CPE_EXTRAS_AUTO_FP_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext('Mark false positive when Dependency-Check made the CPE up from a pip extras name'),
                lazy_gettext('Dependency-Check builds a CPE from every extras name of a pip requirement (example[elasticsearch] '
                             'gives elasticsearch:elasticsearch at the requirement\'s own version) and matches that other '
                             'product\'s CVEs to the requirement. Only Dependency-Check PyPI findings whose CPE check result '
                             'rests on such a CPE alone, and only while the CPE check is on; never when OSS Index or another '
                             'package-level signal ties the CVE to the package, never a KEV, urgent, unscored or Critical '
                             'finding, never when a risk would be left untracked, never against a person\'s decision. Run it '
                             'on the existing findings from Retroactive actions first.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Marks findings false positive automatically. Turning it off reopens what it '
                                     'marked, at the next nightly run.'),
                confirm_text='services.pip_extras_fp_service:switch_confirmation'),
    # MAL-01: off by default and until the owner has read the preview on Retroactive actions (internal plan
    # mal-01-f1-opening.md). On, the nightly run and every import open a Critical finding for a package a scan lists at
    # a version an OSV malicious-package record covers, and notify the project at once.
    SettingSpec('MALICIOUS_PACKAGE_FINDINGS_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext('Open Critical findings for known malicious packages'),
                lazy_gettext('Compare the packages the scan reports list (Dependency-Check, CycloneDX, Trivy with '
                             '--list-all-pkgs) with the OpenSSF malicious-package records in the advisory data (OSV '
                             'MAL ids). A package at a version a record covers gets a Critical, urgent finding that no '
                             'automatic rule closes, and the project\'s contacts and the security admins get an e-mail '
                             'and a chat message at once. Same ecosystem and same package name only. The finding closes '
                             'when the package leaves the scans or OSV withdraws the record. Preview the matches on '
                             'Retroactive actions first.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Opens Critical findings automatically and sends incident e-mails and chat '
                                     'messages to every affected project.'),
                confirm_text='services.malicious_package_service:switch_confirmation'),
    # SBOM-01 (Inventory Watch, owner decisions K1-K12, 2026-10-22): off by default. Every opening path (the nightly
    # step inventory_match_sweep, the import check, the RETRO apply) obeys the first; the lifecycle reads the second
    # (K12: review at two unconfirmed runs, or close with it on).
    SettingSpec('INVENTORY_MATCH_FINDINGS_ENABLED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext('Inventory Watch: open findings from the kept component lists'),
                lazy_gettext('Compare the newest component list of every scan stream (Dependency-Check, CycloneDX, '
                             'Trivy with --list-all-pkgs) with the advisory data (OSV and GitHub advisories that name a '
                             'CVE). A package at an affected version, in an environment whose own scan does not report '
                             'it, gets a finding without waiting for that environment\'s next scan. Same ecosystem and '
                             'same package name only; lists older than 30 days are not used. Preview the matches on '
                             'Retroactive actions first.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Opens findings automatically in every environment whose kept component list '
                                     'holds an affected package version. The first run can open many.'),
                confirm_text='services.inventory_match_service:switch_confirmation'),
    SettingSpec('INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED', 'bool', False, ADVISORY_CONTENT_PAGE,
                lazy_gettext('Inventory Watch: close findings the scanner does not confirm'),
                lazy_gettext('A finding Inventory Watch opened stays open when a later run of a scanner that reads '
                             'the package\'s ecosystem does not report the CVE while the package is still in that run\'s '
                             'component list; it is marked "not confirmed" and, after two such runs, goes to a person '
                             'for review. With this on, it closes by itself at that point instead.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Closes Inventory Watch findings automatically after two unconfirmed scanner '
                                     'runs.')),
)

# --- CPE-02 part 4: the Advisory tab's CPE check section (K5 = a, K6 = a) ------------------------------------------
ADVISORY_CPE_PAGE = ('advisory', 'CPE check')

_SPECS += (
    # Read by the CPE check (part 7: its nightly sweep and the import's pass) and by the package content path's state
    # (part 5).
    SettingSpec('CPE_CHECK_ENABLED', 'bool', False, ADVISORY_CPE_PAGE, lazy_gettext('Check NVD CPE matches'),
                lazy_gettext('For Dependency-Check findings that no package advisory names, test the CPE match NVD '
                             "made against the package's own code and source. Observe only: the result is shown, "
                             'and nothing is closed or reopened.')),
    SettingSpec('CPE_NVD_FETCH_ENABLED', 'bool', False, ADVISORY_CPE_PAGE,
                _ShownLabel(lambda: gettext('Fetch NVD records of the checked CVEs daily (%(time)s)',
                                            time=clock('intel_chain_job'))),
                lazy_gettext('Asks the NVD API for the CVEs the CPE check looks at, at most 100 per request, in the '
                             'nightly threat intel chain. Needs outbound access to services.nvd.nist.gov. Off: upload '
                             'NVD JSON 2.0 files below; a Dependency-Check report also brings the NVD entries it '
                             'used, which are shown but never close anything.'),
                effect='next_job'),
    # CVP-11 C and D: NVD's description, CVSS, CWE, dates, status and references for the CVE page
    # (services/nvd_content_service.py). Off by default; read by the nightly step and the page's Fetch from NVD button.
    SettingSpec('NVD_CVE_CONTENT_SYNC_ENABLED', 'bool', False, ADVISORY_CPE_PAGE,
                _ShownLabel(lambda: gettext('Keep NVD descriptions, CVSS and CWE for the CVE pages daily (%(time)s)',
                                            time=clock('intel_chain_job'))),
                lazy_gettext('Stores what NVD publishes about a CVE (description, CVSS scores and vectors, CWE ids, '
                             'dates, status and references) for every CVE published in the last 12 months, every CISA '
                             'KEV CVE, every CVE a finding names and every CVE already stored, as the last step of the '
                             'nightly threat intel chain. The CVE page shows it labelled NVD, also for a CVE no scanner '
                             'has reported. Admins and security admins can also fetch one CVE from its page. Uses the '
                             'NVD API key below when one is set. Off while the intel feed carries NVD records.'),
                warning=lazy_gettext('Downloads from services.nvd.nist.gov. The first fill reads the CVEs NVD published '
                                     'in the last 12 months (about 98,000 in October 2026, in pages of 2,000 records '
                                     'and several MB) over a few nights; after that each night reads the day\'s '
                                     'changes and keeps those of the CVEs in scope. The records are kept in the '
                                     'database.'),
                edit_role=ADMIN, confirm=True, effect='next_job'),
    # Optional (K5 = a): NVD answers 5 requests per 30 seconds without a key and 50 with one.
    SettingSpec('NVD_API_KEY', 'secret', '', ADVISORY_CPE_PAGE, lazy_gettext('NVD API key'),
                lazy_gettext('Optional. NVD allows ten times as many requests with a key, and the nightly run then '
                             'makes up to five times as many, so a first fill of many CVEs finishes sooner. It is sent '
                             'only to services.nvd.nist.gov, in the apiKey header.'),
                maximum=128, edit_role=ADMIN, effect='next_job'),
)

# -- Scans / Coverage policy (SET-02 group F, 2026-09-30) ----------------------------------------------------
# F's other keys are not settings ("who changes it?": nobody): METRICS_MAX_DAYS and DEV_REPORT_MAX_ROWS are
# constants in their readers, RATE_LIMIT_AUTH_FAILURE becomes one with SEC-12 (services/rate_limiter.py), and
# RATE_LIMIT_LOGIN was never applied and is gone.
COVERAGE_PAGE = ('scans', 'Coverage policy')
#: The scan categories coverage knows (coverage_service.CATEGORIES reads this).
COVERAGE_CATEGORIES = ('SAST', 'SCA', 'DAST', 'Secrets', 'SBOM', 'IaC')

_SPECS += (
    SettingSpec('COVERAGE_EXPECTED_CATEGORIES', 'multi', 'SCA,Secrets', COVERAGE_PAGE,
                lazy_gettext('Required scan categories'),
                lazy_gettext('A project without a fresh scan in one of these has a coverage gap on the Scan coverage and '
                   'Operations pages.'), choices=COVERAGE_CATEGORIES),
    SettingSpec('COVERAGE_FRESHNESS_DAYS', 'int', 30, COVERAGE_PAGE, lazy_gettext('A scan counts as fresh for'),
                lazy_gettext('An older last successful scan no longer covers its category.'), minimum=1, maximum=365,
                unit=lazy_gettext('days')),
)

CI_RECIPES_PAGE = ('scans', 'CI recipes')

_SPECS += (
    # --- CIGEN-01. Scans / CI recipes (admin) ----------------------------------------------------------------------
    # MT: an organization may want its own mirror registry; this key is a candidate for ORG scope (MT-05).
    SettingSpec('CI_RECIPE_IMAGE_OVERRIDES', 'image_map', {}, CI_RECIPES_PAGE, lazy_gettext('Recipe images (mirror)'),
                lazy_gettext('A JSON object from recipe name to image, for a registry mirror, e.g. '
                '{"Trivy Scan": "registry.example/aquasec/trivy:0.74.0"}. Recipes not named keep their pinned image. '
                '"Upload (curl)" names the CI upload job\'s image (curl, sed and tr under sh).'),
                edit_role=ADMIN),
)

# -- Mail / Weekly report schedule (OPS-02, user decision S4, 2026-09-30) ------------------------------------------
# When each weekly report goes out. The defaults are the schedule before the setting: Monday 05:00 and 08:00, Turkey
# time. The reports' job checks every five minutes whether a report is due (services/schedule.py,
# `weekly_reports_job`), so a save applies from the next check without a restart; the report claims its week, so it
# goes out at most once a week, whichever day is chosen.
REPORT_SCHEDULE_PAGE = ('mail', 'Weekly report schedule')

# RPT-02 part 3 (K6 a, 2026-10-09): how long a scan report's file is kept. Who changes it: an administrator, from the
# installation's legal or contractual retention (a bank keeps three years, another customer less) and its disk.
# 0 keeps every file (RPT-01 K2); otherwise 30 to 3650 days, and the nightly `scan_report_maintenance_job` removes the
# bytes of older ready reports (services/scan_report_retention.py). Removing is not undone, so a change is confirmed
# with the number of files the next run removes.
SCAN_REPORTS_PAGE = ('mail', 'Scan reports')

# INTG-09 part D (K32 a, D6): the installation switch of the inbound webhook path. Seeded off and left off in this
# installation: opening `/integrations/webhooks/<id>` to the providers is a deployment decision (the providers' IP
# ranges, or a self-managed GitLab's local-network rule). Each connection has its own switch too; both must be on.
#
# INTG-SCM-TAB-RETIRE-01 part A: the three integration switches (this one, ISSUE_RULES_PAGE and DEPENDENCY_UPDATES_PAGE)
# live on Integrations > Connected features, under its "Integration switches" heading, not on the SCM Integration tab, which was retired (part D).
# That page opens for the tab's three roles (admin, sec_admin, manager); each switch keeps its key, default, edit role
# and confirmation.
INTEGRATIONS_INBOUND_PAGE = ('connected-features', 'Inbound webhooks')

# INTG-12 part A (K6 a, K57 a, organizer decision O2): the installation switch of the rule engine that opens tracker
# issues for matching findings. Seeded off and left off: opening it is the user's decision. A rule has its own mode too
# (a new rule starts in dry run and writes no issue), so two things must be on before a single issue is opened.
ISSUE_RULES_PAGE = ('connected-features', 'Automatic issues')

# AIR-05, moved here by INTG-SCM-TAB-RETIRE-01 part A: Renovate and Dependabot pull/merge request tracking. Off by
# default; admin and sec_admin change it (the default edit role), as on the old tab. The key and the default are
# unchanged, and a value saved before stays as it was (the readers parse '1'/'0' as well as 'true'/'false').
DEPENDENCY_UPDATES_PAGE = ('connected-features', 'Dependency updates')


def _weekday_name(index):
    """Monday..Sunday in the reader's language, from CLDR as on the scan schedules page (no catalogue entry)."""
    def render():
        from babel.dates import get_day_names
        from flask_babel import get_locale
        return get_day_names('wide', locale=get_locale() or 'en')[index]
    return _ShownLabel(render)


WEEKDAY_LABELS = {day: _weekday_name(index) for index, day in enumerate(WEEKDAYS)}
_REPORT_DAY_HELP = lazy_gettext('At most one report a week. After a change, a report that has not gone out this week '
                                'goes on the new day and time if they are still ahead or less than an hour past; '
                                'otherwise the change starts next week.')
_REPORT_TIME_HELP = lazy_gettext('24-hour time, Turkey time (Europe/Istanbul). The report goes out within five minutes '
                                 'of it: a change applies from the next check, every five minutes, with no restart.')

_SPECS += (
    SettingSpec('WEEKLY_MANAGER_REPORT_DAY', 'enum', 'mon', REPORT_SCHEDULE_PAGE, lazy_gettext('Manager report day'),
                _REPORT_DAY_HELP, choices=WEEKDAYS, choice_labels=WEEKDAY_LABELS, edit_role=ADMIN),
    SettingSpec('WEEKLY_MANAGER_REPORT_TIME', 'schedule_time', '05:00', REPORT_SCHEDULE_PAGE,
                lazy_gettext('Manager report time'), _REPORT_TIME_HELP, edit_role=ADMIN),
    SettingSpec('WEEKLY_DEVELOPER_REPORT_DAY', 'enum', 'mon', REPORT_SCHEDULE_PAGE,
                lazy_gettext('Developer report day'), _REPORT_DAY_HELP, choices=WEEKDAYS,
                choice_labels=WEEKDAY_LABELS, edit_role=ADMIN),
    SettingSpec('WEEKLY_DEVELOPER_REPORT_TIME', 'schedule_time', '08:00', REPORT_SCHEDULE_PAGE,
                lazy_gettext('Developer report time'), _REPORT_TIME_HELP, edit_role=ADMIN),

    # --- RPT-02 part 3: scan report file retention (K6-K8 a) -------------------------------------------------------
    SettingSpec('SCAN_REPORT_FILE_RETENTION_DAYS', 'int', 90, SCAN_REPORTS_PAGE,
                lazy_gettext('Keep report files for (days)'),
                lazy_gettext('How many days, from 30 to 3650, a report file is kept after it was generated (90 by '
                             'default; 0 keeps every file). Only the file is removed, by the nightly job, and never '
                             'one of the latest files of a report (the next setting): the report\'s number, '
                             'requester, counts and SHA-256 values stay, and downloading a report does not keep '
                             'its file longer.'),
                minimum=0, maximum=3650, edit_role=ADMIN, effect='next_job', confirm=True,
                warning=lazy_gettext('A removed report file cannot be restored. The report page, its number and its '
                                     'SHA-256 values stay; a download of a removed file answers that the file is '
                                     'gone.'),
                confirm_text='services.scan_report_retention:confirm_text'),
    SettingSpec('SCAN_REPORT_KEEP_LATEST', 'int', 3, SCAN_REPORTS_PAGE,
                lazy_gettext('Always keep the latest report files (per report)'),
                lazy_gettext('How many of the latest files of each report are kept however old they are (3 by '
                             'default, 0 to 50; 0 keeps none back). A report is one environment and scanner '
                             'stream, one environment\'s comparisons, one project, one portfolio, one report '
                             'schedule or one evidence pack scope, counted per file format.'),
                minimum=0, maximum=50, edit_role=ADMIN, effect='next_job', confirm=True,
                warning=lazy_gettext('A lower number lets the next nightly run remove older report files; a removed '
                                     'report file cannot be restored. The report page, its number and its SHA-256 '
                                     'values stay.'),
                confirm_text='services.scan_report_retention:confirm_text_keep_latest'),

    # --- RPT-03 part 2: the electronic seal's time stamp server (K3 a, K6 a) ---------------------------------------
    # Who changes them: an administrator, from the time stamp service the organisation subscribes to (in Turkey an
    # ESHS service with a user name and password). Empty: the seal has no time stamp (PAdES B-B), and nothing leaves.
    SettingSpec('SCAN_REPORT_TSA_URL', 'url', '', SCAN_REPORTS_PAGE, lazy_gettext('Time stamp server (TSA)'),
                lazy_gettext('The RFC 3161 address of a time stamp server; each sealed PDF report then carries its '
                             'time stamp (PAdES B-T). http is accepted (a time stamp carries its own signature); with '
                             'a user name or password the address must be https. Empty: sealed without a time '
                             'stamp. When the server does not answer, the report is sealed without one and says so.'),
                edit_role=ADMIN, effect='next_job'),
    SettingSpec('SCAN_REPORT_TSA_USERNAME', 'text', '', SCAN_REPORTS_PAGE, lazy_gettext('Time stamp server user name'),
                lazy_gettext('Optional: sent as HTTP Basic authentication, over https only.'),
                maximum=256, edit_role=ADMIN, effect='next_job'),
    SettingSpec('SCAN_REPORT_TSA_PASSWORD', 'secret', '', SCAN_REPORTS_PAGE, lazy_gettext('Time stamp server password'),
                lazy_gettext('Optional: sent with the user name, over https only. May come from the environment.'),
                maximum=512, edit_role=ADMIN, effect='next_job'),

    # --- INTG-09 part D: the inbound webhook path (K32 a: off in this installation; D6: two switches) ------------
    SettingSpec('INTEGRATION_WEBHOOKS_ENABLED', 'bool', False, INTEGRATIONS_INBOUND_PAGE,
                lazy_gettext('Accept provider webhooks'),
                lazy_gettext('Opens the path /integrations/webhooks/<id> for every connection whose own Webhooks switch '
                             'is on. Deliveries are verified with the connection\'s secret, recorded once per delivery '
                             'and read back from the tracker by the minute job; nothing in a delivery is trusted. Off: '
                             'the path answers 404 and polling alone reads the trackers.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('This opens an inbound path. The dashboard must be reachable by the providers '
                                     '(their IP ranges on the ingress, or a self-managed GitLab allowed to call the local '
                                     'network), over HTTPS. A leaked secret can only cause a needless read of an issue '
                                     'the dashboard already knows; it cannot change a finding.')),

    # --- AIR-05: Renovate MR tracking (on Connected features since INTG-SCM-TAB-RETIRE-01 part A) -----------------
    SettingSpec('RENOVATE_REFRESH_ENABLED', 'bool', False, DEPENDENCY_UPDATES_PAGE,
                lazy_gettext('Refresh dependency updates from GitLab, GitHub and Azure DevOps (every 10 minutes)'),
                lazy_gettext('Off by default. While it is off, Renovate MR tracking stops refreshing: the app makes '
                             'no GitLab or GitHub calls for it, and the Dependency updates page says tracking is '
                             'off. Takes effect on the next run, without a restart.'),
                # NAV-DEPUPD-01: the sidebar item follows this switch (services/navigation.py `_SWITCH_CACHE_KEY`, a
                # literal here for the reason INTEL_FEED_ENABLED_CACHE_KEYS is one).
                effect='next_job', invalidates=('nav:dependency_updates_on',)),

    # --- INTG-12 part A: rule-based issue creation (K6 a, K57 a: off; a new rule starts in dry run) -------------------
    SettingSpec('ISSUE_RULES_ENABLED', 'bool', False, ISSUE_RULES_PAGE, lazy_gettext('Open issues by rule'),
                lazy_gettext('Lets the rules written for a Project or a Product open tracker issues for the findings '
                             'they match, every 20 minutes, through the Project\'s issue tracker binding. A rule starts '
                             'in dry run and writes no issue until a person makes it live. Off: no rule runs, and '
                             'the issues people open by hand are not affected.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Turning this on lets live rules open issues in your trackers without anyone '
                                     'clicking. A rule opens at most its daily limit of issues a day, and never for a '
                                     'finding a person closed or excluded. Review each rule in dry run first.')),

    # --- ISSUE-AUTOBIND-01 part A: the issue target derived from the repository address (off until the owner turns it
    # on; it gates the automatic layer only, a binding a person set always wins) ------------------------------------
    SettingSpec('ISSUE_AUTO_TARGET_ENABLED', 'bool', False, ISSUE_RULES_PAGE,
                lazy_gettext('Derive the issue target from the repository address'),
                lazy_gettext('A project whose environments name a repository on a host with a saved GitLab connection '
                             'that opens issues gets that repository as its issue target, unless a target was set '
                             'for the project itself. Off: only targets set by a person are used, and the project '
                             'page shows the target it would get. Existing issues never move.'),
                edit_role=ADMIN,
                help_link=('issue_target_preview.page', lazy_gettext('Preview the targets before turning this on'),
                           ('admin', 'sec_admin'))),
)

# -- Authentication / Sign-in (LOGIN-02 hotfix 0.8.3; LOGIN-04) --------------------------------------------------------
# Where "Continue" on the sign-in page sends the browser: straight to one identity provider of the Keycloak realm
# (`kc_idp_hint`), so Keycloak's own page is skipped. Empty: no hint; Keycloak shows its own page, or its Identity
# Provider Redirector decides (services/login_idp_hint.py). No lookup through the admin API (LOGIN-04, D2a).
SIGN_IN_PAGE = ('authentication', 'Sign-in')
#: A Keycloak identity provider alias as this setting accepts it: letters, digits, '.', '_' and '-' only. Stricter than
#: Keycloak itself, on purpose: the value goes into the authorization URL and onto the settings page.
IDP_ALIAS = re.compile(r'[A-Za-z0-9._-]{1,255}')

_SPECS += (
    SettingSpec('KEYCLOAK_IDP_HINT', 'idp_alias', '', SIGN_IN_PAGE, lazy_gettext('Identity provider for Continue'),
                lazy_gettext('The alias of the Keycloak identity provider that Continue on the sign-in page goes to '
                             'directly (kc_idp_hint). Empty: no hint; Keycloak shows its own page, or its Identity '
                             'Provider Redirector decides. "Other sign-in options" on the page never sends an alias.'),
                edit_role=ADMIN),
    # KC-03 (user decision S3 a): the Keycloak group whose members get the read-only manager role. The sign-in and the
    # 15-minute sync read it (utils/role_mapping.configured_manager_group), and Users → role writes it.
    SettingSpec('KEYCLOAK_MANAGER_GROUP', 'keycloak_group', DEFAULT_MANAGER_GROUP, SIGN_IN_PAGE,
                lazy_gettext('Manager group'),
                lazy_gettext('The Keycloak group whose members get the manager role: they see every project and '
                             'change nothing. Create the group in Keycloak first. If you rename it here but not in '
                             'Keycloak, its members become users at their next sign-in or within 15 minutes.'),
                edit_role=ADMIN),
)

# -- API tokens / Self-service tokens (TOK-SELF-01, owner decision 2026-10-25) -----------------------------------------
# The switch on the API tokens page (/config/api-tokens). Off (the default): only admin and sec_admin make tokens, as
# before. On: a po makes tokens for the Products it holds a grant on, and a developer, maintainer or owner of a Project
# for that Project (services/self_service_token_service.py). Admin only, with a confirmation.
API_TOKENS_PAGE = ('api-tokens', 'Self-service tokens')

_SPECS += (
    SettingSpec('SELF_SERVICE_TOKENS_ENABLED', 'bool', False, API_TOKENS_PAGE,
                lazy_gettext('Self-service API tokens'),
                lazy_gettext('Lets a product owner create API tokens for the Products they hold a grant on, and a '
                             'developer, maintainer or owner of a Project create tokens for that Project, on their '
                             'profile page and in the CI integration wizard. Such a token carries at most the read, '
                             'import, gate and scan scopes, expires after at most 365 days, works only while its creator keeps '
                             'that access, and a person holds at most 5 of them. Off: only admins and security admins '
                             'create tokens; tokens made earlier keep working until they expire or are revoked.'),
                edit_role=ADMIN, confirm=True,
                warning=lazy_gettext('Turning this on lets people outside the security team create credentials that '
                                     'upload to, read and scan their own Products and Projects.')),
)

# -- Instance branding / Links (OSS-01 R-02, website link) -------------------------------------------------------------
# The product is published under the AGPL; section 13 gives every user of a network service the right to the source of
# the version they use. The footer links to the address built into this version (services/product_identity.py); an
# operator who runs a modified version points the link at their own source here. The branding context caches the
# footer's address, so a save or reset drops that entry (the literal equals services/branding_service._CTX_KEY, held
# equal by tests/test_oss_01_source_link.py; an import would bring the image library into the registry).
# WEBSITE_URL is the second link of the section (the section was "Source code" while it held one).
LINKS_PAGE = ('branding', 'Links')
BRANDING_CONTEXT_CACHE_KEYS = ('branding:context',)

_SPECS += (
    SettingSpec('SOURCE_CODE_URL', 'url', '', LINKS_PAGE, lazy_gettext('Source code address'),
                lazy_gettext('Where the "Source code" link in the page footer points. The product is licensed under '
                             'the AGPL-3.0, which gives everyone who uses it over a network a right to the source of '
                             'the version they use: if you run a modified version, enter the address of your own '
                             'source here. An http or https address. Empty: the address built into this version is '
                             'used, if it has one.'),
                edit_role=ADMIN, invalidates=BRANDING_CONTEXT_CACHE_KEYS),
    SettingSpec('WEBSITE_URL', 'url', '', LINKS_PAGE, lazy_gettext('Website address'),
                lazy_gettext('Where the website link in the page header, the page footer and the sign-in page points. '
                             'The link shows the instance name. An http or https address. Empty: the address built '
                             'into this version is used, if it has one.'),
                edit_role=ADMIN, invalidates=BRANDING_CONTEXT_CACHE_KEYS),
)

#: Keys an older form wrote before the registry took them over (SETTINGS_META rows, or the /config/vuln-intel form's
#: advisory sync fields and its EPSS/KEV and No-Fix switches); their rules need the registry's save, and no other form
#: writes them now.
TAKEN_OVER_FROM_OLD_FORMS = ('MANUAL_SCAN_AGENT_IMAGE', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED',
                            'VULN_INTEL_ADVISORY_ECOSYSTEMS', 'ADV_CONTENT_CHECK_ENABLED',
                            'ADV_CONTENT_AUTO_DISMISS_ENABLED',
                            'NO_FIX_AUTO_RA_ENABLED', 'VULN_INTEL_AUTO_FETCH_ENABLED')

SETTINGS: dict = {spec.key: spec for spec in _SPECS}
#: The write-only keys (INT-03 part 2): no page, answer or audit row carries their value, and the settings page's
#: reveal endpoint refuses them (with every key outside SETTINGS_META).
SECRET_KEYS = frozenset(spec.key for spec in _SPECS if spec.secret)


def spec_for(key):
    return SETTINGS.get(key)


def default_of(key):
    """The code default of a registered key. Readers call this instead of repeating the literal."""
    return SETTINGS[key].default


def specs_in(group) -> list:
    return [spec for spec in _SPECS if spec.group == tuple(group)]


def may_edit(spec, role) -> bool:
    return role == 'admin' or (spec.edit_role == SECURITY_CONFIG and role == 'sec_admin')


# -- values -------------------------------------------------------------------------------------------------------------

_TRUE, _FALSE = ('1', 'true', 'yes', 'on'), ('0', 'false', 'no', 'off')


def parse(spec, raw):
    """The typed value `raw` means for this key. Raises SettingValueError with a message for the field."""
    text = '' if raw is None else str(raw).strip()
    if spec.type == 'bool':
        if text.lower() in _TRUE:
            return True
        if text.lower() in _FALSE:
            return False
        raise SettingValueError(gettext('Choose on or off.'))
    if spec.type == 'int':
        try:
            value = int(text)
        except ValueError:
            raise SettingValueError(gettext('Enter a whole number.')) from None
        if spec.minimum is not None and value < spec.minimum or spec.maximum is not None and value > spec.maximum:
            raise SettingValueError(gettext('Enter a number from %(minimum)s to %(maximum)s.',
                                            minimum=f'{spec.minimum:g}', maximum=f'{spec.maximum:g}'))
        return value
    if spec.type == 'float':
        try:
            value = float(text)
        except ValueError:
            raise SettingValueError(gettext('Enter a number.')) from None
        if value != value or (spec.minimum is not None and value < spec.minimum
                              or spec.maximum is not None and value > spec.maximum):
            raise SettingValueError(gettext('Enter a number from %(minimum)s to %(maximum)s.',
                                            minimum=f'{spec.minimum:g}', maximum=f'{spec.maximum:g}'))
        return value
    if spec.type == 'enum':
        if text not in spec.choices:
            raise SettingValueError(gettext('Choose one of the listed options.'))
        return text
    if spec.type == 'image_ref':
        if not text and spec.default == '':
            return text     # an optional image (MANUAL_SCAN_BUILD_IMAGE): empty means not configured
        if not _IMAGE_REF.fullmatch(text) or len(text) > 255:
            raise SettingValueError(gettext('Enter an image reference such as registry.example/scan-runner@sha256:<64 hex>.'))
        return text
    if spec.type == 'image_digest':
        if text and not _DIGEST.fullmatch(text):
            raise SettingValueError(gettext('Enter sha256: followed by 64 hexadecimal characters, or leave it empty.'))
        return text.lower()
    if spec.type == 'git_ref':
        if not _valid_git_ref(text):
            raise SettingValueError(gettext('Enter a branch or tag name (no spaces, "..", or ~^:?*[\\ characters).'))
        return text
    if spec.type == 'dns_label':
        if not _DNS_LABEL.fullmatch(text):
            raise SettingValueError(gettext('Enter a DNS label: lowercase letters, digits and "-", at most 63 characters.'))
        return text
    if spec.type == 'image_map':
        return _image_map(text)
    if spec.type == 'k8s_pvc_ref':
        if text and not K8S_PVC_REF.fullmatch(text):
            raise SettingValueError(gettext('Enter pvc/<name> (a lowercase Kubernetes name), or leave it empty.'))
        return text
    if spec.type == 'k8s_name':
        if text and not K8S_NAME.fullmatch(text):
            raise SettingValueError(gettext('Enter a lowercase Kubernetes name (letters, digits, "-" and "."), or leave '
                                            'it empty.'))
        return text
    if spec.type == 'k8s_volume_ref':
        if text and not K8S_VOLUME_REF.fullmatch(text):
            raise SettingValueError(gettext('Enter configmap/<name> or pvc/<name> (a lowercase Kubernetes name), '
                                            'or leave it empty.'))
        return text
    if spec.type in ('k8s_quantity', 'k8s_cpu'):
        amount = quantity(spec, text)
        if amount is None:
            raise SettingValueError(gettext('Enter a number of Mi or Gi (e.g. 512Mi, 4Gi).') if spec.type == 'k8s_quantity'
                                    else gettext('Enter CPU cores (e.g. 2, 0.5) or millicores (e.g. 200m).'))
        if spec.minimum is not None and amount < spec.minimum or spec.maximum is not None and amount > spec.maximum:
            raise SettingValueError(gettext('Enter %(minimum)s to %(maximum)s.', minimum=_format_amount(spec, spec.minimum),
                                            maximum=_format_amount(spec, spec.maximum)))
        return text
    if spec.type == 'multi':
        by_key = {choice.lower(): choice for choice in spec.choices}
        picked = [item.strip() for item in text.split(',') if item.strip()]
        unknown = [item for item in picked if item.lower() not in by_key]
        if unknown:
            raise SettingValueError(gettext('Not one of the listed options: %(options)s.', options=', '.join(unknown)))
        chosen = {by_key[item.lower()] for item in picked}
        if not chosen:
            raise SettingValueError(gettext('Choose at least one.'))
        return ','.join(choice for choice in spec.choices if choice in chosen)
    if spec.type == 'schedule_time':
        # A time of day the scheduler acts at (OPS-02 S4): HH:MM, 24-hour, in its zone, never in the hours zones with
        # daylight saving change their clocks (services/schedule.py, CLOCK_CHANGE_HOURS).
        match = _SCHEDULE_TIME.fullmatch(text)
        if match is None:
            raise SettingValueError(gettext('Enter a 24-hour time as HH:MM.'))
        at = time_of_day(int(match.group(1)), int(match.group(2)))
        if in_clock_change_hours(at):
            start, end = clock_change_hours_text()
            raise SettingValueError(gettext('Choose a time outside %(start)s–%(end)s: that is when clocks change in '
                                            'time zones with daylight saving time.', start=start, end=end))
        return hhmm(at)
    if spec.type == 'url':
        from urllib.parse import urlsplit
        if not text and spec.default == '':
            return ''               # an address that has no official one yet (INT-03's feed): not configured
        try:
            parts = urlsplit(text)
        except ValueError:
            parts = None
        if (parts is None or parts.scheme not in ('http', 'https') or not parts.hostname or len(text) > 2048
                or any(ch.isspace() or ord(ch) < 32 for ch in text) or parts.username or parts.password):
            if spec.default == '':
                raise SettingValueError(gettext('Enter a URL with a host and no credentials, or leave it empty.'))
            raise SettingValueError(gettext('Enter an http(s) URL with a host and no credentials; Reset restores the '
                                            'official address.'))
        return text
    if spec.type == 'secret':
        # INT-03 part 2: write-only. '' is "no value" (a save reads an empty field as "keep it"). A value is one token:
        # no spaces or line breaks (a pasted line break is stripped above). The message never repeats the value.
        if not text:
            return ''
        limit = int(spec.maximum) if spec.maximum is not None else _SECRET_MAX_LENGTH
        if len(text) > limit or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise SettingValueError(gettext('Enter the value without spaces or line breaks, at most %(maximum)s '
                                            'characters.', maximum=limit))
        return text
    if spec.type == 'idp_alias':
        # LOGIN-04: empty (no hint) or one alias. `none`, the 0.8.3 spelling of "no hint", is stored as empty. The
        # message never repeats the value.
        if not text or text.lower() == 'none':
            return ''
        if not IDP_ALIAS.fullmatch(text):
            raise SettingValueError(gettext('Enter an identity provider alias (letters, digits, ".", "_" and "-"), '
                                            'or leave it empty.'))
        return text
    if spec.type == 'keycloak_group':
        # KC-03: one Keycloak group name (no path), never the group of another role. The message never repeats the
        # value.
        if not valid_manager_group(text):
            raise SettingValueError(gettext('Enter a group name (letters, digits, ".", "_" and "-") that is not the '
                                            'group of another role.'))
        return text
    if spec.type == 'text':
        # RPT-03: one line of printable text (a user name), at most `maximum` characters; '' when not set.
        limit = int(spec.maximum) if spec.maximum is not None else 256
        if len(text) > limit or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise SettingValueError(gettext('Enter one line of at most %(maximum)s characters.', maximum=limit))
        return text
    if spec.type == 'duration':
        # INT-08 part 4: a Go duration (Trivy's --timeout), hours, minutes and seconds in that order. Empty: the tool's
        # own default.
        if not text and spec.default == '':
            return ''
        seconds = duration_seconds(text)
        if seconds is None or (spec.minimum is not None and seconds < spec.minimum
                               or spec.maximum is not None and seconds > spec.maximum):
            raise SettingValueError(gettext('Enter a duration such as 15m, 1h or 90s, from %(minimum)s to '
                                            '%(maximum)s, or leave it empty.',
                                            minimum=_format_duration(spec.minimum),
                                            maximum=_format_duration(spec.maximum)))
        return text
    raise SettingValueError(gettext('Unsupported type %(type)s.', type=repr(spec.type)))


_DURATION = re.compile(r'(?=\d)(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?')


def duration_seconds(text):
    """The seconds a duration such as `15m`, `1h30m` or `90s` means; None when it is not one."""
    match = _DURATION.fullmatch(str(text or '').strip())
    if match is None:
        return None
    hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return hours * 3600 + minutes * 60 + seconds


def _format_duration(seconds):
    seconds = int(seconds or 0)
    if seconds % 3600 == 0:
        return f'{seconds // 3600}h'
    return f'{seconds // 60}m' if seconds % 60 == 0 else f'{seconds}s'


#: The longest value of a `secret` key that gives no `maximum` of its own.
_SECRET_MAX_LENGTH = 4096


_IMAGE_REF = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/:\-]*(@sha256:[0-9a-f]{64})?')
_DIGEST = re.compile(r'sha256:[0-9a-fA-F]{64}')
_INLINE_DIGEST = re.compile(r'@sha256:[0-9a-f]{64}$')
_DNS_LABEL = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?')
#: A ConfigMap or PersistentVolumeClaim by name (a DNS-1123 subdomain, at most 253 characters).
K8S_VOLUME_REF = re.compile(r'(configmap|pvc)/([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)')
#: A Secret (or any namespaced object) by name: a DNS-1123 subdomain, at most 253 characters.
K8S_NAME = re.compile(r'[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?')
K8S_PVC_REF = re.compile(r'pvc/([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)')
_QUANTITY = re.compile(r'(\d+)(Mi|Gi)')
_SCHEDULE_TIME = re.compile(r'([01]?\d|2[0-3]):([0-5]\d)')
_CPU = re.compile(r'(\d+)m|(\d+(?:\.\d+)?)')


def _image_map(text) -> dict:
    """A JSON object from CI recipe name (services/ci_recipes.py) to an image reference."""
    from services.ci_recipes import parse_overrides
    try:
        data = parse_overrides(text)
    except ValueError as exc:
        raise SettingValueError(str(exc)) from None
    bad = sorted(name for name, image in data.items()
                 if not isinstance(image, str) or not _IMAGE_REF.fullmatch(image) or len(image) > 255)
    if bad:
        raise SettingValueError(gettext('Not an image reference for %(names)s: use registry/name:tag or '
                                        'registry/name@sha256:<64 hex>.', names=', '.join(bad)))
    return data


def _valid_git_ref(text) -> bool:
    """`git check-ref-format` rules, for a short branch or tag name."""
    if not text or len(text) > 255 or text.startswith(('/', '-')) or text.endswith(('/', '.', '.lock')):
        return False
    if '..' in text or '//' in text or '@{' in text or text == '@':
        return False
    return not any(ch in '~^:?*[\\' or ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text)


def quantity(spec, text):
    """A Kubernetes quantity in the spec's base unit (MiB, or millicores for CPU); None when unreadable."""
    text = str(text or '').strip()
    if spec.type == 'k8s_quantity':
        match = _QUANTITY.fullmatch(text)
        return None if match is None else int(match.group(1)) * (_GI if match.group(2) == 'Gi' else 1)
    match = _CPU.fullmatch(text)
    if match is None:
        return None
    return int(match.group(1)) if match.group(1) else round(float(match.group(2)) * 1000)


def _format_amount(spec, amount):
    if spec.type == 'k8s_cpu':
        return f'{amount}m' if amount < 1000 or amount % 1000 else f'{amount // 1000}'
    return f'{amount // _GI}Gi' if amount % _GI == 0 else f'{amount}Mi'


def parse_page(spec, raw):
    """The typed value of a field as the page posts it: in page units (MB), bounds checked in stored units."""
    if spec.scale == 1:
        return parse(spec, raw)
    text = '' if raw is None else str(raw).strip()
    try:
        page_value = int(text)
    except ValueError:
        raise SettingValueError(gettext('Enter a whole number of %(unit)s.', unit=spec.unit)) from None
    try:
        return parse(spec, page_value * spec.scale)
    except SettingValueError:
        raise SettingValueError(gettext('Enter %(minimum)s to %(maximum)s %(unit)s.', minimum=f'{spec.minimum / spec.scale:g}',
                                        maximum=f'{spec.maximum / spec.scale:g}', unit=spec.unit)) from None


def to_page(spec, text) -> str:
    """A stored value as the page shows it (bytes as MB); unreadable values are shown as they are."""
    if spec.scale == 1:
        return text
    try:
        value = int(str(text).strip())
    except (TypeError, ValueError):
        return text
    return str(value // spec.scale) if value % spec.scale == 0 else f'{value / spec.scale:.2f}'


def stored(spec, value) -> str:
    """How a typed value is written to `system_setting` (readers parse it back)."""
    if spec.type == 'bool':
        return 'true' if value else 'false'
    if spec.type == 'image_map':
        return json.dumps(value, sort_keys=True)
    return str(value)


def shown(spec, value) -> str:
    """How a value appears in an audit row: secrets never."""
    return '***' if spec.secret else ('' if value is None else str(value))


def current(spec, rows=None):
    """(value as text, source) the page shows: the database row, else the environment, else the code default.

    SEC-24: a sealed row is opened in memory (a rule that checks the intel feed key's form reads the key, not its
    sealed text); one that does not open is '' from the database, never the environment's value or the default."""
    if rows is None:
        from models import SystemSetting
        from models import db
        row = db.session.get(SystemSetting, spec.key)
    else:
        row = rows.get(spec.key)
    if row is not None and row.value is not None:
        from services.secret_seal import SecretUnreadable
        from services.settings_service import open_stored
        try:
            return open_stored(spec.key, row.value), SOURCE_DATABASE
        except SecretUnreadable:
            return '', SOURCE_DATABASE
    env = os.environ.get(spec.key)
    if env is not None:
        return env, SOURCE_ENV
    return stored(spec, spec.default), SOURCE_DEFAULT


@dataclass(frozen=True)
class Rule:
    """A rule between keys, or on one key beyond what its type checks (the intel feed's https address and key form):
    `check(value_of)` returns an error message for `error_key`, or None.

    `writes` are the keys a save must leave as they were when the rule breaks; `reads` may include keys of another
    section (the report cap reads the import limit).
    """
    error_key: str
    writes: tuple
    reads: tuple
    check: object


def _backoff(value):
    cap, base = value('NO_FIX_BACKOFF_CAP_DAYS'), value('NO_FIX_UNKNOWN_RETRY_DAYS')
    return gettext('Must be at least the unknown-retry days (%(days)s).', days=base) if cap < base else None


def _agent_image_pinned(value):
    image, digest = value('MANUAL_SCAN_AGENT_IMAGE'), value('MANUAL_SCAN_AGENT_IMAGE_DIGEST')
    if _INLINE_DIGEST.search(image) or digest:
        return None
    return gettext('The runner image must be pinned: end it with @sha256:... or give its digest below.')


def _zap_image_pinned(value):
    image, digest = value('MANUAL_SCAN_IMAGE__ZAP'), value('MANUAL_SCAN_IMAGE_DIGEST__ZAP')
    if not image or _INLINE_DIGEST.search(image) or digest:
        return None
    return gettext('The ZAP image must be pinned: end it with @sha256:... or give its digest below, or leave it empty.')


def _build_image_pinned(value):
    image = value('MANUAL_SCAN_BUILD_IMAGE')
    if not image or _INLINE_DIGEST.search(image):
        return None
    return gettext('The build sandbox image must be pinned: end it with @sha256:..., or leave it empty.')


def _report_cap(value):
    report, imports = value('MANUAL_SCAN_REPORT_MAX_BYTES'), value('SCAN_IMPORT_MAX_BYTES')
    if report > imports:
        return gettext('Must be at most the largest report an import accepts (%(size)s MB).', size=imports // _MB)
    return None


def _request_at_most_limit(scanner, kind):
    request_key, limit_key = resource_key(scanner, f'{kind}_REQUEST'), resource_key(scanner, f'{kind}_LIMIT')

    def check(value):
        spec = SETTINGS[request_key]
        if quantity(spec, value(request_key)) > quantity(spec, value(limit_key)):
            return gettext('The request may not exceed the limit.')
        return None
    return Rule(request_key, (request_key, limit_key), (request_key, limit_key), check)


def _project_budget(value):
    project, daily = value('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET'), value('AI_REVIEW_DAILY_TOKEN_BUDGET')
    if project > 0 and daily > 0 and project > daily:
        return gettext('Must be at most the daily budget (%(budget)s).', budget=daily)
    return None


def _single_flight_wait(value):
    wait, lease = value('AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS'), value('AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS')
    return gettext('Must be at most the lease (%(seconds)s seconds).', seconds=lease) if wait > lease else None


def _intel_feed_address(value):
    """INT-03 part 2: the feed address is https, and one the download client takes (a host; no login, query or
    fragment). The client also takes http to this machine, for the tests' server; the page never stores that."""
    from urllib.parse import urlsplit
    from services.intel_feed_client import is_usable_address
    address = value('INTEL_FEED_URL')
    if not address:
        return None                 # not configured
    try:
        https = urlsplit(address).scheme.lower() == 'https'
    except ValueError:
        https = False
    if https and is_usable_address(address):
        return None
    return gettext('The feed service is reached over https only: enter an https address with a host and no login, '
                   'query or fragment.')


def _intel_feed_key(value):
    """INT-03 part 2: the licence key has the form the download client sends, RFC 6750's bearer token (`_` included:
    INT-05's keys start `sfk_`), at most 512 characters. The message never repeats the key."""
    from services.intel_feed_client import is_licence_key
    key = value('INTEL_FEED_LICENCE_KEY')
    if not key or is_licence_key(key):
        return None
    return gettext('Use letters, digits and - . _ ~ + / only, with = only at the end (the form of a bearer token), '
                   'at most %(maximum)s characters.', maximum=LICENCE_KEY_MAX_LENGTH)


def _scan_report_retention(value):
    """RPT-02 part 3: 0 (off) or 30 to 3650 days; a retention shorter than a month is refused (K6 a)."""
    from services.scan_report_retention import RETENTION_MAX_DAYS, RETENTION_MIN_DAYS, valid_days
    if valid_days(value('SCAN_REPORT_FILE_RETENTION_DAYS')):
        return None
    return gettext('Enter 0 to keep every file, or a number of days from %(minimum)s to %(maximum)s.',
                   minimum=RETENTION_MIN_DAYS, maximum=RETENTION_MAX_DAYS)


def _scan_report_tsa(value):
    """RPT-03 part 2 (K3 a): the time stamp server's address passes the connection address check with http allowed
    (this key only: `netcheck.check_admin_address(allow_http=True)`), and is https when a user name or a password is
    set (a password never goes over plain http). The message never repeats a credential."""
    from urllib.parse import urlsplit
    from services.integrations import netcheck
    address = value('SCAN_REPORT_TSA_URL')
    if not address:
        return None
    check = netcheck.check_admin_address(address, allow_http=True)
    if not check.ok:
        return netcheck.reason_text(check.reason)
    try:
        https = urlsplit(address).scheme.lower() == 'https'
    except ValueError:
        https = False
    if not https and (value('SCAN_REPORT_TSA_USERNAME') or value('SCAN_REPORT_TSA_PASSWORD')):
        return gettext('With a user name or password the time stamp server address must be https.')
    return None


_RULES = (
    Rule('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET',
         ('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET', 'AI_REVIEW_DAILY_TOKEN_BUDGET'),
         ('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET', 'AI_REVIEW_DAILY_TOKEN_BUDGET'), _project_budget),
    Rule('AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS',
         ('AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS', 'AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS'),
         ('AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS', 'AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS'), _single_flight_wait),
    Rule('NO_FIX_BACKOFF_CAP_DAYS', ('NO_FIX_BACKOFF_CAP_DAYS', 'NO_FIX_UNKNOWN_RETRY_DAYS'),
         ('NO_FIX_BACKOFF_CAP_DAYS', 'NO_FIX_UNKNOWN_RETRY_DAYS'), _backoff),
    Rule('MANUAL_SCAN_AGENT_IMAGE', ('MANUAL_SCAN_AGENT_IMAGE', 'MANUAL_SCAN_AGENT_IMAGE_DIGEST'),
         ('MANUAL_SCAN_AGENT_IMAGE', 'MANUAL_SCAN_AGENT_IMAGE_DIGEST'), _agent_image_pinned),
    Rule('MANUAL_SCAN_IMAGE__ZAP', ('MANUAL_SCAN_IMAGE__ZAP', 'MANUAL_SCAN_IMAGE_DIGEST__ZAP'),
         ('MANUAL_SCAN_IMAGE__ZAP', 'MANUAL_SCAN_IMAGE_DIGEST__ZAP'), _zap_image_pinned),
    Rule('MANUAL_SCAN_BUILD_IMAGE', ('MANUAL_SCAN_BUILD_IMAGE',), ('MANUAL_SCAN_BUILD_IMAGE',), _build_image_pinned),
    Rule('MANUAL_SCAN_REPORT_MAX_BYTES', ('MANUAL_SCAN_REPORT_MAX_BYTES',),
         ('MANUAL_SCAN_REPORT_MAX_BYTES', 'SCAN_IMPORT_MAX_BYTES'), _report_cap),
    Rule('INTEL_FEED_URL', ('INTEL_FEED_URL',), ('INTEL_FEED_URL',), _intel_feed_address),
    Rule('INTEL_FEED_LICENCE_KEY', ('INTEL_FEED_LICENCE_KEY',), ('INTEL_FEED_LICENCE_KEY',), _intel_feed_key),
    Rule('SCAN_REPORT_FILE_RETENTION_DAYS', ('SCAN_REPORT_FILE_RETENTION_DAYS',), ('SCAN_REPORT_FILE_RETENTION_DAYS',),
         _scan_report_retention),
    Rule('SCAN_REPORT_TSA_URL', ('SCAN_REPORT_TSA_URL', 'SCAN_REPORT_TSA_USERNAME', 'SCAN_REPORT_TSA_PASSWORD'),
         ('SCAN_REPORT_TSA_URL', 'SCAN_REPORT_TSA_USERNAME', 'SCAN_REPORT_TSA_PASSWORD'), _scan_report_tsa),
) + tuple(_request_at_most_limit(scanner, kind)
          for scanner in RESOURCE_ROWS for kind in ('CPU', 'MEMORY', 'STORAGE'))


def section_view(group, role, *, errors=None, pending=None) -> dict:
    """What a settings section renders: each field with its value, source, editability and error.

    `pending` is {key: new value} of `confirm` keys waiting for their confirmation step.
    """
    from models import SystemSetting, db
    from services.settings_service import SECRET_SET, SECRET_UNSET, stored_state
    specs = specs_in(group)
    rows = {row.key: row for row in db.session.query(SystemSetting)
            .filter(SystemSetting.key.in_([s.key for s in specs])).all()}
    fields = []
    for spec in specs:
        value, source = current(spec, rows)
        if spec.secret:
            # Write-only (INT-03 part 2): whether there is a value and where it comes from, never the value.
            # SEC-24: `secret_state` is `unreadable` for a stored value that does not open (it still counts as set).
            row = rows.get(spec.key)
            state = (stored_state(spec.key, row.value) if row is not None and row.value is not None
                     else (SECRET_SET if str(value or '').strip() else SECRET_UNSET))
            fields.append({'spec': spec, 'value': '', 'is_set': state != SECRET_UNSET, 'secret_state': state,
                           'source': source, 'editable': may_edit(spec, role), 'error': (errors or {}).get(spec.key)})
            continue
        fields.append({'spec': spec, 'value': to_page(spec, value), 'source': source, 'editable': may_edit(spec, role),
                       'error': (errors or {}).get(spec.key)})
    confirmations = []
    for key, new in (pending or {}).items():
        spec = spec_for(key)
        if spec is not None and spec.group == tuple(group) and may_edit(spec, role) and not spec.secret:
            value, _source = current(spec, rows)
            confirmations.append({'spec': spec, 'from': to_page(spec, value), 'to': new,
                                  'text': confirmation_text(spec, new) or spec.warning})
    view = {'group': '|'.join(group), 'anchor': anchor_of(group), 'fields': fields, 'confirmations': confirmations}
    if tuple(group) == RESOURCES_PAGE:
        # A table, not a list: a row per scanner with a runner adapter, a column per field. No free key names.
        by_key = {f['spec'].key: f for f in fields}
        view['columns'] = [name for name, _kind, _default, _max in RESOURCE_FIELDS]
        view['grid'] = [(scanner, [by_key[resource_key(scanner, name)] for name in view['columns']])
                        for scanner in RESOURCE_ROWS]
    return view


def anchor_of(group) -> str:
    """The page anchor of a section; several sections can share a page."""
    return 'registry-' + re.sub(r'[^a-z0-9]+', '-', '-'.join(group).lower()).strip('-')


def confirmation_text(spec, new):
    """What the confirmation step says a change to `new` will do, from the spec's `confirm_text` provider. A provider
    that fails falls back to the spec's warning (None here); a database error in it aborted the transaction, so the
    session is rolled back before the page goes on reading through it."""
    if not spec.confirm_text:
        return None
    try:
        import importlib
        module, name = spec.confirm_text.split(':')
        return getattr(importlib.import_module(module), name)(new)
    except Exception as exc:
        import logging
        from models import db
        logging.getLogger(__name__).warning('confirmation text for %s failed (%s)', spec.key, type(exc).__name__)
        db.session.rollback()
        return None


def group_from(token):
    """The (page, section) a form's `group` field names, if it is a registered one."""
    parts = tuple(str(token or '').split('|', 1))
    return parts if len(parts) == 2 and specs_in(parts) else None


# -- save and reset ------------------------------------------------------------------------------------------------

@dataclass
class SaveResult:
    saved: list = field(default_factory=list)       # keys written
    errors: dict = field(default_factory=dict)      # key -> message
    unconfirmed: list = field(default_factory=list)  # confirm keys changed without their confirmation
    refused: list = field(default_factory=list)     # keys this role may not edit


def save(group, form, role, *, actor=None) -> SaveResult:
    """Write the fields of `group` whose value changed on the form. Only registered keys are read from `form`.

    `form[key]` is the new value, `form['original__' + key]` the value the page showed, and
    `form['confirm__' + key]` the confirmation of a `confirm` key.
    """
    from models import SystemSetting, db
    from services.settings_service import SettingsService, carries_sealed_marker, sealed_marker_message
    from utils.audit import log_action

    result = SaveResult()
    rows = {row.key: row for row in db.session.query(SystemSetting)
            .filter(SystemSetting.key.in_([s.key for s in specs_in(group)])).all()}
    pending = {}
    effective = {}
    for spec in specs_in(group):
        text, source = current(spec, rows)
        try:
            effective[spec.key] = parse(spec, text)
        except SettingValueError:
            effective[spec.key] = spec.default
        if spec.key not in form:
            continue
        if spec.type == 'multi' and hasattr(form, 'getlist'):
            raw = ','.join(v for v in form.getlist(spec.key) if v)      # checkboxes; a hidden '' marks the field
        else:
            raw = form.get(spec.key)
        if carries_sealed_marker(raw):
            # SEC-24: stored, it would be taken for an encrypted value and be unreadable at once.
            result.errors[spec.key] = sealed_marker_message()
            continue
        if spec.secret:
            # Write-only (INT-03 part 2): the page never had the value, so an empty field keeps it, and a typed value
            # is a change without being compared with the stored one (the answer would tell whether a guess matched).
            if not str(raw or '').strip():
                continue
            try:
                new = parse_page(spec, raw)
            except SettingValueError as exc:
                result.errors[spec.key] = str(exc)
                continue
        else:
            original = form.get(f'original__{spec.key}', to_page(spec, text))
            try:
                new = parse_page(spec, raw)
            except SettingValueError as exc:
                if str(raw).strip() != str(original).strip():
                    result.errors[spec.key] = str(exc)
                continue
            try:
                before = parse_page(spec, original)
            except SettingValueError:
                before = None
            if new == before:
                continue                                    # unchanged on the page: nothing is written
        if not may_edit(spec, role):
            result.refused.append(spec.key)
            continue
        if spec.confirm and form.get(f'confirm__{spec.key}') != 'yes':
            result.unconfirmed.append(spec.key)
            continue
        pending[spec.key] = (new, text, source)
        effective[spec.key] = new

    # A rule between keys is judged on what the save would leave; a violation this save did not touch (stored
    # before) is not this save's error. Every key a broken rule writes stays as it was.
    def value_of(key):
        if key in effective:
            return effective[key]
        spec = SETTINGS[key]
        try:
            return parse(spec, current(spec)[0])
        except SettingValueError:
            return spec.default
    for rule in _RULES:
        if not any(k in pending for k in rule.writes):
            continue
        message = rule.check(value_of)
        if message:
            result.errors[rule.error_key] = message
            for k in rule.writes:
                pending.pop(k, None)

    settings = SettingsService()
    for key, (new, old_text, source) in pending.items():
        spec = SETTINGS[key]
        # The stored description is the English label whatever the request's language: a translation written here
        # would show Turkish to the next English reader of system_setting (I18N-05).
        with force_locale('en'):
            description = str(spec.label)
        if not settings.set(key, stored(spec, new), description=description, is_secret=spec.secret):
            result.errors[key] = gettext('Could not be saved; see the application log.')
            continue
        result.saved.append(key)
        _invalidate(spec)
        log_action('settings_update', target_type='setting', target_id=key, actor=actor,
                   detail=f'{key}: {shown(spec, old_text)} ({source}) → {shown(spec, stored(spec, new))} (database)')
    return result


def _invalidate(spec):
    """Drop the shared-CACHE entries whose readers would otherwise show the old value for a while."""
    if not spec.invalidates:
        return
    try:
        from flask import current_app
        cache = current_app.config.get('CACHE')
        for key in spec.invalidates if cache else ():
            cache.delete(key)
    except Exception:
        pass    # the readers' own TTL still ends it


def reset(key, role, *, actor=None) -> bool:
    """Delete the database row of `key`: its value comes from the environment or the code default again."""
    from services.settings_service import SettingsService
    from utils.audit import log_action
    spec = spec_for(key)
    if spec is None or not may_edit(spec, role):
        return False
    text, source = current(spec)
    if source != SOURCE_DATABASE:
        return False
    if not SettingsService().delete(key):
        return False
    _invalidate(spec)
    after, after_source = current(spec)
    log_action('settings_reset', target_type='setting', target_id=key, actor=actor,
               detail=f'{key}: {shown(spec, text)} (database) → {shown(spec, after)} ({after_source})')
    return True
