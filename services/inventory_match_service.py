"""SBOM-01 (Inventory Watch): the component inventory, matched against every advisory that names a CVE.

MAL-01 keeps the newest component list of every scan stream (`n_scan_component`) and matches it against one advisory
class (OSV `MAL-*`). This module generalises that matcher: every current inventory row whose package version an
advisory row with a CVE affects is a *target* -- the finding the environment would have if its scanner had reported the
CVE. Phase 1 is `evaluate` and its preview (RETRO kind `inventory_matches`, `services/retro_inventory_matches.py`).
Phase 2 opens the targets (`open_target`, behind INVENTORY_MATCH_FINDINGS_ENABLED), runs their lifecycle
(`lifecycle_pass`, whatever the switch says), the nightly intel chain step `inventory_match_sweep` and the post-import
check of one environment.

**Matching** (owner decisions K1 to K9, 2026-10-22): the join and the version judgement are MAL-01's own
(`inventory_match_common.matched_rows`, `record_affects`): same ecosystem only, same package key
(`scan_component_service.component_key`), a version the comparator cannot read never matches (`version_unreadable`,
counted). Advisory rows are those of OSV and GitHub with a CVE (K7: rows without one are only counted, `no_cve`). The
rows of every advisory that names one CVE for the package are judged together, so GHSA and PYSEC naming the same CVE are
one target. K4 revised (owner, 2026-10-23, SBOM-01-F2): a range-less row with an explicit version list (OSV's
`affected[].versions`, `n_advisory_intel.affected_versions`) affects exactly those versions; a feed row with no range,
no fixed version and no list says nothing about versions and never makes a target (counted, `all_versions_row`); an
internal advisory's "every version" row is a person's own statement and still matches. Malicious-package records
(`MAL-*`) are MAL-01's (`malicious_package_service`) and are never matched here (counted, `malicious_package`).

**Internal advisories** (INV-03 part 1, `services/internal_advisory_service.py`): a published one's rows sit in
`n_advisory_intel` with `source='internal'` and `advisory_id` `INT-<id>`, and are matched like feed rows. With a CVE they
join the feed rows of that CVE (one target, the union of the ranges); without one (K5) the target's key is the
`INT-<id>` (`cve_key`): the finding's `cve` stays empty, no scanner can confirm it (no K12 run), and its rows being gone
or narrowed is the advisory's own word (withdrawn or edited): no feed freshness is asked and `WITHDRAWN_CLOSE_MAX` does
not hold those closures. Severity (K3): the CVE's merged CVSS, else the internal advisory's, else K6. A CVE linked later
(part 3, `internal_advisory_service.relink_cve`) re-keys the `INT-` findings to the CVE, so the CVE target is
`already_derived`, the K12 counter and K11 read the CVE, and the INT- key keeps no rows. K12's scanner clock reads only
the feed rows of a CVE: a scanner learns a CVE from the feeds, never from an internal advisory.

**What a target says** -- `reason` is None when the target would be opened, else why not (first match wins):
`already_derived` (a derived finding with the uid exists, open, closed or withdrawn: the uid is shared with ADV-14, so
an ADV-14 finding of the same CVE, package and version is the same risk), `scanner_reports` (K5: the environment's own
scanner finding of the same CVE and package version is open), `person_decided` (a person closed the scanner finding:
false positive, risk acceptance, out of scope; sticky), `inventory_stale` (K3: every list that holds the package is older
than `scan_stream_service.DEFAULT_STALE_DAYS`, previewed only). Two flags leave the target eligible and are counted
apart: `scanner_dropped` (a scanner finding the import closed while the inventory still lists the version: still opened,
K5 c) and `scanner_ran_after_advisory` (K12: the newest list's scan ran after the advisory was known and its scanner
covers the ecosystem, `inventory_match_common.scanner_covers`, yet it does not report the CVE: the scanner had its
chance, so the target starts with `unconfirmed_runs = 1`). The advisory's first-known time is the oldest
`COALESCE(published_at, created_at)` of its rows: `published_at` is OSV's `published` (migration 245, written by the
advisory sync); `created_at` alone is when this installation first stored the row, and the first sync stamped every
old CVE with that day.

INV-09, a `jdk` target (an installation: vendor = the package key, version in JEP 223 form) is held by a scanner finding
that is the same installation under another name, for K5 and K11 alike (`_same_jdk`): an OS package finding whose name
and version `runtime_components.jdk_entry` resolves to the target's vendor and version (Trivy's
`java-25-amazon-corretto-headless`, `openjdk-21-jre`; never the other way round: an OS target is not matched by a JDK
finding), and an ecosystem-less binary JVM finding (Grype: `openjdk`, `java_sdk`, `jdk`, `jre`, `21.0.12.1+1-LTS`) whose
JEP 223 version is the target's, with the vendor from its `purl-namespace:` tag, else from the install path Grype
reports as the finding's `file_path` (`/usr/lib/jvm/java-21-amazon-corretto/release`, read with the words
`runtime_components.vendor_from_hint` uses), else only when the environment's current `jdk` rows at that version have one
vendor and it is the target's (two vendors: no match, two records are better than a wrong closure).

The scanner finding's package is read the way every other ADV rule reads it (`resolve_ecosystem_and_package`). Where that
cannot name an ecosystem (a Dependency-Check Maven finding with no group), the finding counts as the same package only
when its component name is the listed name, the key or the key's artifact part, with the same version and the same CVE:
an unreadable scanner finding errs toward *not* opening a second record of a risk the scanner already carries.

**The finding** (K2, K6, K10): derived kind `inventory_match` in the environment's `Derived findings` stream
(`derived_finding_service.derived_test`, the same advisory lock per environment), ADV-14's uid, tags `sca` (`os-package` on
an OS package row, INV-06, with `os_family`/`os_release` from its key), `derived`, `inventory-match`, `ecosystem:<eco>`;
its description starts "Created by Inventory Watch" and names the component list
it came from. Severity: the CVE's merged CVSS (`cve_record_service.load_record`), else the highest severity of an open
scanner finding of the CVE anywhere, else Medium with the tag `severity:unrated`. KEV urgency comes through the ordinary
priority path (`recompute_finding_priority`); no notification at creation (K2). Its SLA starts on the day it is made.

**The lifecycle** (`lifecycle_decision`, first match wins):
- `scanner_verified` (K11): an open scanner finding of the environment carries the CVE on the package at the version.
  The scanner's finding is the record: it gets the note "First found by Inventory Watch on D; verified by <scanner>"
  and an `inventory_match_verified` lifecycle event naming this finding; this finding closes as its duplicate
  (`duplicate_of_id`, ADV-14's link). One finding stays open.
- `package_gone`: the environment holds component lists and none lists the package at this version (it left, or an
  upgrade reached a version the advisory no longer affects) -> mitigated. INV-11-F1: when a version the lists hold now
  is still affected (or cannot be compared) and nothing else tracks it (no finding with its uid in the environment, no
  scanner finding of the CVE on it that is open or that a person decided), the finding stays open on its own uid and an
  `inventory_match_version_moved` event names the versions (`_versions_still_at_risk`): with the switch off nothing
  would open the new version, so closing would drop the risk.
- `record_withdrawn`: no advisory row of the CVE for the package remains, the advisory sync is fresh and the ecosystem
  still holds rows -> out of scope. `record_narrowed`: rows remain, none affects the version any more, the sync is
  fresh -> out of scope. Both together at most `WITHDRAWN_CLOSE_MAX` a run.
- otherwise K12: each current list of a scanner that covers the ecosystem, scanned after the advisory was known, that
  lists the package at the version and does not report the CVE is one *unconfirmed run*. Each run is recorded once as an
  `inventory_match_unconfirmed` lifecycle event (payload: its test, scanner and date) with the note "Not confirmed by
  <scanner> (run D)". The count is the events since the finding's last reopening (`unconfirmed_count`): no column, no
  migration. At `UNCONFIRMED_REVIEW_RUNS` (2) the finding goes to the review queue (`review_case_service`, case type
  `inventory_unconfirmed`), or, with INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED on, closes as out of scope
  ("not confirmed by <scanner>, 2 runs").
- Reopen: only this lifecycle's own `package_gone`, `record_withdrawn` and `record_narrowed` closures, when the version
  is back and affected and no scanner reports it. A person's decision is never undone: a finding a person reopened is
  never closed again here, and a review case a person resolved holds the automatic close back.
"""
import json
import logging
from datetime import date, datetime, timedelta, timezone

from flask_babel import gettext

from services import derived_finding_service as derived
from services.advisory_ecosystems import JDK
# The feed sources and the internal advisories' source live in `advisory_intel_sources` (where readers that must not see
# internal rows take `feed_rows()` from); re-exported here for the matcher and its callers.
from services.advisory_intel_sources import FEED_SOURCES, INTERNAL_PREFIX, INTERNAL_SOURCE  # noqa: F401
from services.threat_intel_service import BLOCK_VERIFIED
from services.derived_evidence_service import scanner_closed_it as _scanner_closed_it
from services.inventory_match_common import (CHUNK, MAL_PREFIX, MATCH_ECOSYSTEMS, is_all_versions_row, matched_rows,
                                             range_text, record_affects, row_key, scanner_covers, start_import_check)

logger = logging.getLogger(__name__)

KIND = derived.DERIVED_KIND_INVENTORY
KIND_WITHDRAWN = derived.DERIVED_KIND_INVENTORY_WITHDRAWN
SETTING_KEY = 'INVENTORY_MATCH_FINDINGS_ENABLED'
#: K12: close an unconfirmed finding after two unconfirmed runs instead of sending it to review.
AUTO_CLOSE_SETTING_KEY = 'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED'
#: K10: the feature's name for people (finding label, actor, RETRO card). The ids stay `inventory_match`.
DISPLAY_NAME = 'Inventory Watch'
SYSTEM_ACTOR_NAME = DISPLAY_NAME
SYSTEM_ACTOR_EMAIL = 'inventory-watch@secops.local'
#: The advisory sources whose rows are matched: the feeds and the internal advisories.
SOURCES = FEED_SOURCES + (INTERNAL_SOURCE,)
TAG = 'inventory-match'
UNRATED_TAG = 'severity:unrated'
#: INV-03: the tag of a finding an internal advisory's rows opened (beside `inventory-match`).
INTERNAL_TAG = 'internal-advisory'
#: INV-06: the tag of a finding opened on an OS package row, in place of `sca` (the parsers' tag for OS packages).
OS_PACKAGE_TAG = 'os-package'
#: INV-03 K2: the trigger of the findings opened at an internal advisory's publication.
TRIGGER_INTERNAL_ADVISORY = 'internal_advisory'
#: The nightly step's `job_run` and claim name (services/intel_chain_service.py, services/schedule.py).
SWEEP_JOB_NAME = 'inventory_match_sweep'
#: At most this many withdrawn or narrowed closures in one run; above it none is applied and Job Health says so.
WITHDRAWN_CLOSE_MAX = 25
#: K12: consecutive unconfirmed runs that send a finding to review (or close it, with the second switch on).
UNCONFIRMED_REVIEW_RUNS = 2

REASON_EXISTS = 'already_derived'
REASON_SCANNER_REPORTS = 'scanner_reports'
REASON_PERSON_DECIDED = 'person_decided'
REASON_STALE = 'inventory_stale'
#: SBOM-01-F4 (K14): only Dependency-Check's lock or requirements list holds the package and a current installed-package
#: list of the same environment (another scanner that covers the ecosystem) does not hold it at any version.
REASON_NOT_INSTALLED = 'not_installed'
REASON_NOT_MATCHED = 'not_matched'
#: The scanner finding the import closed while the inventory still lists the version (opened by default, K5 c).
SCANNER_DROPPED = 'scanner_dropped'
#: K12: the scanner covering the ecosystem ran after the advisory was known and does not report the CVE.
RAN_AFTER_ADVISORY = 'scanner_ran_after_advisory'
#: Reasons, in the order a target is given one.
REASONS = (REASON_EXISTS, REASON_SCANNER_REPORTS, REASON_PERSON_DECIDED, REASON_STALE, REASON_NOT_INSTALLED)

LIFECYCLE_KEEP = 'keep'
LIFECYCLE_VERIFIED = 'scanner_verified'
LIFECYCLE_GONE = 'package_gone'
LIFECYCLE_WITHDRAWN = 'record_withdrawn'
LIFECYCLE_NARROWED = 'record_narrowed'
LIFECYCLE_UNCONFIRMED = 'not_confirmed'
#: The closures this lifecycle may undo itself (K11's duplicate and K12's close are never reopened here).
_REOPENABLE = (LIFECYCLE_GONE, LIFECYCLE_WITHDRAWN, LIFECYCLE_NARROWED)

EVENT_CREATED = 'inventory_match_created'
EVENT_UNCONFIRMED = 'inventory_match_unconfirmed'
#: Written on the scanner's finding when it verifies an Inventory Watch finding (K11).
EVENT_VERIFIED = 'inventory_match_verified'
#: This module's own events that change no state (read past when asking what closed a finding last).
#: An automatic close this lifecycle held back (KEV or urgent, or a person verified the finding), with why: read by
#: nobody's state logic, recorded once per decision, reason and cycle so the history says why the finding stayed open.
EVENT_CLOSE_HELD = 'inventory_match_close_held'
#: INV-11-F1: the version left the lists for one the advisory still affects, so the finding stays open. Recorded once
#: per set of versions and cycle; changes no state.
EVENT_VERSION_MOVED = 'inventory_match_version_moved'
_INFO_EVENTS = (EVENT_CREATED, EVENT_UNCONFIRMED, EVENT_CLOSE_HELD, EVENT_VERSION_MOVED)
#: A person verified the finding (`NativeFinding.verified`): no out-of-scope close of this module takes it.
HELD_VERIFIED = BLOCK_VERIFIED
#: How old the latest RETRO preview may be for the switch confirmation to quote its count instead of asking for one.
PREVIEW_QUOTE_MAX_AGE = timedelta(days=7)

#: CVEs per scanner-finding statement.
_CVE_CHUNK = 500
_SEVERITIES = ('Critical', 'High', 'Medium', 'Low')


def reason_label(code):
    return {
        REASON_EXISTS: gettext('A derived finding exists already'),
        REASON_SCANNER_REPORTS: gettext("The environment's own scan already reports it"),
        REASON_PERSON_DECIDED: gettext('A person already decided about the scanner finding'),
        REASON_STALE: gettext('The component list is older than 30 days'),
        REASON_NOT_INSTALLED: gettext("Not installed: only a lock or requirements file lists it, and the "
                                      "environment's installed package list does not"),
        REASON_NOT_MATCHED: gettext('No longer matched'),
    }.get(code, code)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _setting(key, settings=None) -> bool:
    from services.setting_registry import default_of
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    return parse_bool(settings.get(key), default_of(key), key=key)


def enabled(settings=None) -> bool:
    """INVENTORY_MATCH_FINDINGS_ENABLED: every opening path obeys it (off by default). The lifecycle does not."""
    return _setting(SETTING_KEY, settings)


def auto_close_enabled(settings=None) -> bool:
    """INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED (K12, off by default): close at two unconfirmed runs instead of review."""
    return _setting(AUTO_CLOSE_SETTING_KEY, settings)


def _actor():
    from utils.audit import system_actor
    return system_actor(SYSTEM_ACTOR_NAME, email=SYSTEM_ACTOR_EMAIL)


# -- the inventory side -----------------------------------------------------------------------------------------------

def _list_info(session, test_ids):
    """{test id: (scan date, scanner name)} of the component lists' tests."""
    from models.native import NativeScanTool, NativeTest
    ids = sorted(set(test_ids))
    info = {}
    for start in range(0, len(ids), CHUNK):
        rows = (session.query(NativeTest.id, NativeTest.scan_date, NativeScanTool.name)
                .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
                .filter(NativeTest.id.in_(ids[start:start + CHUNK])))
        for test_id, scan_date, tool in rows:
            info[test_id] = (scan_date, tool or '')
    return info


#: Dependency-Check's catalogue names (`scanner_catalog_service.normalize_scanner_name`): its lists read lock and
#: requirements files without their environment markers or dependency groups (SBOM-01-F4).
_DEPENDENCY_CHECK_NAMES = frozenset({'dependencycheckscan', 'dependencycheck'})


def _is_dependency_check(scanner):
    from services.scanner_catalog_service import normalize_scanner_name
    return normalize_scanner_name(scanner) in _DEPENDENCY_CHECK_NAMES


def _installed_keys(session, lists, info, grouped, limit):
    """SBOM-01-F4: {test id: {(ecosystem, package key)}} of the current lists of the environments that have a candidate
    target, read only from lists another scanner than Dependency-Check wrote that are not older than `limit`. One
    SELECT per `CHUNK` lists, never one per target. A candidate is a group every list of which is Dependency-Check's."""
    from models.native import NativeScanComponent
    candidate_envs = {env for (env, _cve, _eco, _key, _version), entry in grouped.items()
                      if entry['test_ids'] and all(_is_dependency_check((info.get(t) or (None, ''))[1])
                                                   for t in entry['test_ids'])}
    wanted = sorted(t for env in candidate_envs for t in lists.get(env, ())
                    if not _is_dependency_check((info.get(t) or (None, ''))[1])
                    and info.get(t, (None, ''))[0] is not None and info[t][0] >= limit)
    keys = {t: set() for t in wanted}
    for start in range(0, len(wanted), CHUNK):
        rows = (session.query(NativeScanComponent.test_id, NativeScanComponent.ecosystem, NativeScanComponent.package)
                .filter(NativeScanComponent.test_id.in_(wanted[start:start + CHUNK])).distinct())
        for test_id, ecosystem, package in rows:
            keys[test_id].add((ecosystem, package))
    return keys


def _not_installed(env, eco, key, entry_tests, lists, info, installed):
    """K14: every list holding the package is Dependency-Check's, the environment has a current list of another scanner
    that covers the ecosystem, and none of those lists holds the package key at any version."""
    if not entry_tests or not all(_is_dependency_check((info.get(t) or (None, ''))[1]) for t in entry_tests):
        return False
    covering = [t for t in lists.get(env, ()) if t in installed and scanner_covers(info[t][1], eco)]
    return bool(covering) and not any((eco, key) in installed[t] for t in covering)


def is_internal_key(key):
    """Whether a target key (the CVE slot of the uid) is an internal advisory's own id: INV-03 K5, an internal
    advisory without a CVE keys its targets by `INT-<id>`."""
    return (key or '').strip().upper().startswith(INTERNAL_PREFIX)


def cve_key(row):
    """The key an advisory row's targets are grouped and named by: its CVE, upper case; for an internal row without
    one (INV-03 K5) its `INT-<id>`; '' for a feed row without one (never matched, K7)."""
    cve = (row.cve or '').strip().upper()
    if cve:
        return cve
    if row.source == INTERNAL_SOURCE:
        return (row.advisory_id or '').strip().upper()
    return ''


def _internal_only_runtimes():
    """INV-06 K4: an OS package or a JDK is matched only through an internal advisory. A feed row counts only for a
    language registry (`MATCH_ECOSYSTEMS`); no distribution feed is read, so a feed row naming an OS key or `jdk`
    (none is written today) is never this matcher's evidence."""
    from sqlalchemy import or_
    from models.native import NativeAdvisoryIntel
    return or_(NativeAdvisoryIntel.ecosystem.in_(sorted(MATCH_ECOSYSTEMS)), NativeAdvisoryIntel.source == INTERNAL_SOURCE)


def is_os_package_target(target):
    """Whether a target (or its ecosystem) is an OS package (`amazon:2023`, `debian:12`): its finding is tagged
    `os-package`, not `sca` (INV-06). A `jdk` row stays `sca`."""
    from services.advisory_ecosystems import is_os_ecosystem
    ecosystem = target.get('ecosystem') if isinstance(target, dict) else target
    return is_os_ecosystem(ecosystem)


def _cve_filters():
    """The advisory rows the matcher reads: feed rows with a CVE, and every internal row (INV-03 K5: one without a CVE
    is keyed by its `INT-<id>`, `cve_key`). OS packages and JDKs only through internal rows (INV-06 K4)."""
    from sqlalchemy import and_, or_
    from models.native import NativeAdvisoryIntel
    return [or_(and_(NativeAdvisoryIntel.cve.isnot(None), NativeAdvisoryIntel.cve != ''),
                NativeAdvisoryIntel.source == INTERNAL_SOURCE),
            NativeAdvisoryIntel.source.in_(SOURCES), _internal_only_runtimes()]


def _feed_cve_filters():
    """Feed rows with a CVE only: what tells whether an ecosystem's feed data is there at all."""
    from models.native import NativeAdvisoryIntel
    return [NativeAdvisoryIntel.cve.isnot(None), NativeAdvisoryIntel.cve != '',
            NativeAdvisoryIntel.source.in_(FEED_SOURCES)]


def _no_cve_filters():
    from sqlalchemy import or_
    from models.native import NativeAdvisoryIntel
    # MAL-01 owns the malicious-package records (`MAL-*`, almost all without a CVE): they are not "no CVE" here.
    # INV-03: an internal row without a CVE is matched (keyed by its INT- id), so it is not counted here either.
    return [or_(NativeAdvisoryIntel.cve.is_(None), NativeAdvisoryIntel.cve == ''),
            NativeAdvisoryIntel.source.in_(FEED_SOURCES), ~NativeAdvisoryIntel.advisory_id.like('MAL-%'),
            _internal_only_runtimes()]


def _count_no_cve(session, test_env):
    """How many (environment, package version, advisory) matches advisory rows WITHOUT a CVE would give (K7: counted,
    never opened). The same version judgement as the CVE rows."""
    grouped = {}
    for row in matched_rows(session, test_env, _no_cve_filters()):
        env = test_env.get(row.test_id)
        entry = grouped.setdefault((env, row.ecosystem, row.package, row.version, row.advisory_id), {})
        entry[row_key(row.vulnerable_version_range, row.first_patched_version, row.affected_versions)] = {
            'vulnerable_version_range': row.vulnerable_version_range,
            'first_patched_version': row.first_patched_version, 'affected_versions': row.affected_versions}
    return sum(1 for key, rows in grouped.items() if record_affects(key[1], key[3], list(rows.values())) is True)


def first_known(published_at, created_at):
    """The advisory row's first-known time: OSV's publication time when the sync stored it, else when we stored it."""
    return published_at or created_at


def evaluate(session, *, environment_ids=None, now=None, count_no_cve=True, advisory_ids=None):
    """What the current inventories call for: {'targets': {(environment id, uid): target}, 'counts': {...}}. Read only.

    A target is one (environment, CVE, ecosystem, package key, version) and carries: `environment_id`, `project_id`,
    `cve`, `advisory_id` (the GHSA first, else the first id) and `advisory_ids`, `ecosystem`, `package_key`, `name` (as
    listed), `version`, `summary`, `urls`, `ranges` (of the rows judged), `fixed_versions`, `component_ids` (the RETRO
    items), `test_ids`, `scan_date`, `scanner` and `run_test_id` (the newest
    list that holds it), `scanners`, `uid`, `hash`, `existing_id` / `existing_kind`, `scanner_state` (None,
    `scanner_reports`, `person_decided` or `scanner_dropped`), `scanner_finding_ids`, `advisory_first_seen` (the
    first-known time, `first_known`), `scanner_ran_after_advisory` / `unconfirmed_runs` (K12), `stale` and `reason`
    (None: it would be opened; else one of `REASONS`); `not_installed` (SBOM-01-F4, K14) is True when only
    Dependency-Check's lists hold the package and a current installed-package list of the environment (another scanner
    covering the ecosystem) does not hold it at any version: reason `not_installed`, after `inventory_stale`.

    `counts`: `matched` (targets), `version_unreadable` (groups where no row affects the version and one could not be
    judged), `all_versions_row` (groups only a feed row that names no range, no fixed version and no list would have
    matched: K4 revised, never a target), `malicious_package` (package versions a `MAL-*` record with a CVE affects:
    MAL-01's, never a target here), `no_cve` (matches by advisory rows without a CVE; only when `count_no_cve`),
    `lists` (current lists read).

    `advisory_ids` (INV-03 part 2): read only the advisory rows of these ids (the internal advisory preview and its
    publication); `no_cve` is then not counted. A target's ranges are then those rows' alone.
    """
    from models.native import NativeAdvisoryIntel
    from models.native import NativeEnvironment
    from services.scan_component_service import current_list_tests
    from services.scan_stream_service import DEFAULT_STALE_DAYS
    now = now or _now()
    counts = {'matched': 0, 'version_unreadable': 0, 'all_versions_row': 0, 'malicious_package': 0, 'no_cve': 0,
              'lists': 0}
    lists = current_list_tests(session, environment_ids)
    test_env = {test_id: env for env, tests in lists.items() for test_id in tests}
    counts['lists'] = len(test_env)
    if not test_env:
        return {'targets': {}, 'counts': counts}
    info = _list_info(session, test_env)
    grouped = {}
    filters = _cve_filters()
    if advisory_ids is not None:
        wanted = sorted({str(a).strip().upper() for a in advisory_ids if a})
        if not wanted:
            return {'targets': {}, 'counts': counts}
        filters.append(NativeAdvisoryIntel.advisory_id.in_(wanted))
        count_no_cve = False
    malicious = {}
    from itertools import chain
    from services import cna_package_service as cna
    cna_rows = cna.matched_rows(session, test_env) if advisory_ids is None else ()
    for row in chain(matched_rows(session, test_env, filters), cna_rows):
        env = test_env.get(row.test_id)
        if (row.advisory_id or '').strip().upper().startswith(MAL_PREFIX):
            # SBOM-01-F2: a malicious-package record is MAL-01's (it reads every `MAL-` row, with a CVE or without);
            # Inventory Watch only counts what it would have matched.
            mal = malicious.setdefault((env, row.ecosystem, row.package, row.version, row.advisory_id), {})
            mal[row_key(row.vulnerable_version_range, row.first_patched_version, row.affected_versions)] = {
                'vulnerable_version_range': row.vulnerable_version_range,
                'first_patched_version': row.first_patched_version, 'affected_versions': row.affected_versions}
            continue
        cve = cve_key(row)
        if not cve:
            continue
        group_key = (env, cve, row.ecosystem, row.package, row.version)
        # Feed rows are read first. When one speaks for this package/CVE, only its normal evidence is used.
        if row.source == cna.SOURCE and grouped.get(group_key, {}).get('feed'):
            continue
        entry = grouped.setdefault(group_key, {
            'rows': {}, 'component_ids': set(), 'names': set(), 'summary': None, 'urls': [], 'advisory_ids': [],
            'test_ids': set(), 'first_seen': None, 'feed_first_seen': None})
        entry['rows'][row_key(row.vulnerable_version_range, row.first_patched_version, row.affected_versions)] = {
            'vulnerable_version_range': row.vulnerable_version_range,
            'first_patched_version': row.first_patched_version, 'affected_versions': row.affected_versions,
            'internal': row.source == INTERNAL_SOURCE}
        entry['feed'] = entry.get('feed', False) or row.source in FEED_SOURCES
        entry['cna_signal'] = entry.get('cna_signal', False) or (row.source == cna.SOURCE and record_affects(
            row.ecosystem, row.version, [{'vulnerable_version_range': row.vulnerable_version_range,
                                        'first_patched_version': None}]) is True)
        entry['component_ids'].add(row.id)
        entry['test_ids'].add(row.test_id)
        known = first_known(row.published_at, row.created_at)
        if known is not None and (entry['first_seen'] is None or known < entry['first_seen']):
            entry['first_seen'] = known
        if (known is not None and row.source in FEED_SOURCES
                and (entry['feed_first_seen'] is None or known < entry['feed_first_seen'])):
            entry['feed_first_seen'] = known
        entry['names'].add(row.name)
        entry['summary'] = entry['summary'] or row.summary
        if row.advisory_url:
            entry['urls'].append(row.advisory_url)
        if row.advisory_id not in entry['advisory_ids']:
            entry['advisory_ids'].append(row.advisory_id)
    counts['malicious_package'] = sum(1 for (_env, eco, _key, version, _id), rows in malicious.items()
                                      if record_affects(eco, version, list(rows.values())) is True)
    if count_no_cve:
        counts['no_cve'] = _count_no_cve(session, test_env)
    if not grouped:
        return {'targets': {}, 'counts': counts}
    projects = dict(session.query(NativeEnvironment.id, NativeEnvironment.product_id)
                    .filter(NativeEnvironment.id.in_(sorted({k[0] for k in grouped}))))
    limit = _stale_before(now, DEFAULT_STALE_DAYS)
    installed = _installed_keys(session, lists, info, grouped, limit)
    targets = {}
    for (env, cve, eco, key, version), entry in sorted(grouped.items(), key=lambda item: repr(item[0])):
        every = list(entry['rows'].values())
        rows = [r for r in every if not _says_nothing(r)]
        verdict = record_affects(eco, version, rows)
        if verdict is not True and len(rows) < len(every):
            # K4 revised: only a row that names no versions would have matched. Counted, never a target.
            counts['all_versions_row'] += 1
            continue
        if verdict is None:
            counts['version_unreadable'] += 1
        if verdict is not True:
            continue
        uid = derived.derived_uid(cve, eco, key, version)
        dated = sorted(((info.get(t, (None, ''))[0], t) for t in entry['test_ids']),
                       key=lambda item: (item[0] is not None, item[0] or date.min, item[1]))
        newest_date, newest_test = dated[-1]
        ids = sorted(entry['advisory_ids'], key=lambda a: (not a.upper().startswith('GHSA-'), a))
        scanner = (info.get(newest_test) or (None, ''))[1] or 'unknown'
        internal_key = is_internal_key(cve)
        # INV-03: a scanner cannot report an advisory that has no CVE, so its run is never an unconfirmed one; with a
        # CVE, only the feed rows' first-known time counts (a scanner learns a CVE from the feeds, part 3).
        ran_after = bool(not internal_key and scanner_covers(scanner, eco) and newest_date is not None
                         and entry['feed_first_seen'] is not None
                         and newest_date > entry['feed_first_seen'].date())
        urls = _safe_urls(entry['urls'] + ([] if internal_key else [f'https://osv.dev/vulnerability/{cve}']))
        targets[(env, uid)] = {
            'environment_id': env, 'project_id': projects.get(env), 'cve': cve, 'advisory_id': ids[0],
            'advisory_ids': ids, 'ecosystem': eco, 'package_key': key,
            'name': sorted(entry['names'])[0] if entry['names'] else key, 'version': version,
            'summary': entry['summary'], 'urls': urls, 'cna_signal': entry.get('cna_signal', False),
            'ranges': sorted({range_text(r) for r in rows}),
            'fixed_versions': sorted({r['first_patched_version'] for r in rows if r['first_patched_version']}),
            'component_ids': sorted(entry['component_ids']), 'test_ids': sorted(entry['test_ids']),
            'scan_date': newest_date, 'scanner': scanner, 'run_test_id': newest_test,
            'advisory_first_seen': entry['first_seen'], 'scanner_ran_after_advisory': ran_after,
            'unconfirmed_runs': 1 if ran_after else 0,
            'scanners': sorted({(info.get(t) or (None, ''))[1] or 'unknown' for t in entry['test_ids']}),
            'stale': newest_date is None or newest_date < limit,
            'not_installed': _not_installed(env, eco, key, entry['test_ids'], lists, info, installed),
            'uid': uid, 'hash': derived.derived_hash(uid), 'existing_id': None, 'existing_kind': None,
            'scanner_state': None, 'scanner_finding_ids': [], 'reason': None,
        }
    counts['matched'] = len(targets)
    for target_key, (finding_id, kind) in _existing(session, targets).items():
        if target_key in targets:
            targets[target_key]['existing_id'] = finding_id
            targets[target_key]['existing_kind'] = kind
    _mark_scanner_findings(session, [t for t in targets.values() if not t['existing_id']],
                           {('lists', env): tests for env, tests in lists.items()})
    for target in targets.values():
        target['reason'] = _reason_of(target)
    return {'targets': targets, 'counts': counts}


def _says_nothing(row):
    """K4 revised: a feed row with no range, no fixed version and no explicit list. An internal advisory's such row is
    a person's own "every version" (INV-03) and is read as that."""
    return is_all_versions_row(row) and not row.get('internal')


def _stale_before(now, days):
    """The oldest scan date that still counts as fresh."""
    return (now - timedelta(days=days)).date()


def _reason_of(target):
    if target['existing_id']:
        return REASON_EXISTS
    if target['scanner_state'] == REASON_SCANNER_REPORTS:
        return REASON_SCANNER_REPORTS
    if target['scanner_state'] == REASON_PERSON_DECIDED:
        return REASON_PERSON_DECIDED
    if target['stale']:
        return REASON_STALE
    if target.get('not_installed'):
        return REASON_NOT_INSTALLED
    return None


def _safe_urls(urls):
    """The http(s) addresses of `urls`, in order, without repeats."""
    out = []
    for url in urls:
        url = (url or '').strip()
        if url.lower().startswith(('https://', 'http://')) and url not in out and not any(c.isspace() for c in url):
            out.append(url[:500])
    return out


def _existing(session, targets):
    """{(environment id, uid): (finding id, derived_kind)} of the derived findings (any kind: the uid is shared with
    ADV-14 and ADV-28) that already hold `targets`' uids."""
    from models.native import NativeFinding, NativeTest
    uids = sorted({uid for _env, uid in targets})
    found = {}
    for start in range(0, len(uids), CHUNK):
        rows = (session.query(NativeFinding.id, NativeFinding.unique_id_from_tool, NativeTest.environment_id,
                              NativeFinding.derived_kind)
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .filter(NativeFinding.derived_kind.in_(derived.DERIVED_KINDS),
                        NativeFinding.unique_id_from_tool.in_(uids[start:start + CHUNK]))
                .order_by(NativeFinding.id))
        for finding_id, uid, environment_id, kind in rows:
            found.setdefault((environment_id, uid), (finding_id, kind))
    return found


# -- the environment's own scanner findings (K5, K11) -------------------------------------------------------------------

def _finding_state(finding):
    """How a scanner finding stands: `scanner_reports` (open), `person_decided` (false positive, accepted, out of scope,
    or switched off with no mitigation date), `scanner_dropped` (the import closed it: mitigated, no person flag), or
    None (a duplicate: its original is judged on its own)."""
    if finding.duplicate:
        return None
    if finding.false_p or finding.risk_accepted or finding.out_of_scope:
        return REASON_PERSON_DECIDED
    if finding.mitigated is not None:
        return SCANNER_DROPPED
    if finding.active:
        return REASON_SCANNER_REPORTS
    return REASON_PERSON_DECIDED


_STATE_RANK = {REASON_SCANNER_REPORTS: 3, REASON_PERSON_DECIDED: 2, SCANNER_DROPPED: 1}


def _finding_cves(finding):
    """The CVE a finding is about, upper case, as `advisory_verdict_service.sibling_carries_cve` reads it: the scanner's
    `cve`, else the CVE its advisory resolves to."""
    own = (finding.cve or '').strip().upper()
    return own or (finding.resolved_cve or '').strip().upper()


def _same_package(finding, target, jdk_vendors=None):
    """Whether a scanner finding names the target's package at its version. A `jdk` target has its own reading
    (`_same_jdk`); every other target is read as it always was."""
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    from services.scan_component_service import component_key
    eco, package, version_override = resolve_ecosystem_and_package(finding)
    if target['ecosystem'] == JDK:
        return _same_jdk(finding, target, eco, jdk_vendors)
    version = (version_override or finding.component_version or '').strip()
    if version != target['version']:
        return False
    if eco:
        return eco == target['ecosystem'] and bool(package) and component_key(eco, package) == target['package_key']
    name = (finding.component_name or '').strip().casefold()
    key = target['package_key']
    return bool(name) and name in {target['name'].casefold(), key, key.rsplit(':', 1)[-1]}


def _same_jdk(finding, target, eco, jdk_vendors):
    """INV-09: whether a scanner finding is the `jdk` target's installation (vendor = `package_key`, JEP 223 version).

    - K2, an OS package (a Trivy finding of `java-25-amazon-corretto-headless`, `openjdk-21-jre`): its name and version
      resolve through `runtime_components.jdk_entry` to the target's vendor and version. Only this direction: an OS
      target is never matched by a JDK finding.
    - K3, a binary JVM finding no ecosystem names (Grype: `openjdk`, `java_sdk`, `jdk`, `jre`, `21.0.12.1+1-LTS`):
      the version in JEP 223 form is the target's, and the vendor agrees. The vendor is the finding's `purl-namespace:`
      tag when that names one (`ibm` -> `semeru`, `azul` -> `zulu`); Syft writes Corretto and Temurin alike as
      `oracle/openjdk`, so without one the vendor is the one the finding's `file_path` (Grype's location, the install
      path: `/usr/lib/jvm/java-21-amazon-corretto/release`) names through `runtime_components.vendor_from_hint`. A path
      that names none (`/opt/java/openjdk/release`: Temurin and Semeru alike) falls through: the finding counts only
      when the environment's current `jdk` rows at that version have exactly one vendor and it is the target's
      (`jdk_vendors()`, {version: {vendor}}). Two vendors: no match, two records being better than a wrong closure.
    Any other finding (a language package, another ecosystem) is not the installation."""
    from services.advisory_ecosystems import is_os_ecosystem
    from services.os_identity import is_os_package_finding
    from services.runtime_components import is_jvm_product, jdk_entry, jdk_version, namespace_vendor, vendor_from_hint
    name = (finding.component_name or '').strip()
    vendor_key, version = target['package_key'], target['version']
    if is_os_package_finding(finding) or (eco and is_os_ecosystem(eco)):
        entry = jdk_entry(name, (finding.component_version or '').strip())
        return entry is not None and entry[2] == vendor_key and entry[3] == version
    if eco or not is_jvm_product(name) or jdk_version(finding.component_version) != version:
        return False
    for tag in finding.tags or ():
        if isinstance(tag, str) and tag.startswith('purl-namespace:'):
            vendor = namespace_vendor(tag.split(':', 1)[1])
            if vendor:
                return vendor == vendor_key
    vendor = vendor_from_hint(finding.file_path)
    if vendor:
        return vendor == vendor_key
    return (jdk_vendors() if jdk_vendors else {}).get(version) == {vendor_key}


def _jdk_vendors(session, environment_id, cache):
    """{JEP 223 version: {vendor}} of the `jdk` rows in the environment's current component lists (INV-09 K3), read once
    per environment (`cache`, the `('lists', environment)` key `lifecycle_decision` shares)."""
    from models.native import NativeScanComponent
    from services.scan_component_service import current_list_tests
    key = ('jdk_vendors', environment_id)
    if key not in cache:
        if ('lists', environment_id) not in cache:
            cache[('lists', environment_id)] = current_list_tests(session, [environment_id]).get(environment_id, [])
        found = {}
        tests = cache[('lists', environment_id)]
        if tests:
            for version, package in session.query(NativeScanComponent.version, NativeScanComponent.package).filter(
                    NativeScanComponent.test_id.in_(sorted(tests)), NativeScanComponent.ecosystem == JDK):
                found.setdefault(version, set()).add(package)
        cache[key] = found
    return cache[key]


def _mark_scanner_findings(session, targets, cache=None):
    """Set `scanner_state`, `scanner_finding_ids` and `scanner_findings` ([(finding, state)]) on `targets` from the
    scanner findings of their environments, read once per environment and CVE chunk (`derived_kind IS NULL`, through
    `NativeTest.environment_id`). `cache` holds what one pass reads per environment (the `jdk` vendors a Grype JVM
    finding is judged by, `_jdk_vendors`), only when a `jdk` target needs it."""
    from sqlalchemy import or_
    from sqlalchemy.orm import undefer
    from models.native import NativeFinding, NativeTest
    cache = {} if cache is None else cache
    by_env = {}
    for target in targets:
        target.setdefault('scanner_findings', [])
        by_env.setdefault(target['environment_id'], []).append(target)
    for env, env_targets in by_env.items():
        cves = sorted({t['cve'] for t in env_targets})
        advisory_ids = sorted({a for t in env_targets for a in t['advisory_ids']})
        seen = {}
        for start in range(0, max(len(cves), len(advisory_ids)), _CVE_CHUNK):
            cve_chunk, adv_chunk = cves[start:start + _CVE_CHUNK], advisory_ids[start:start + _CVE_CHUNK]
            conditions = ([NativeFinding.cve.in_(cve_chunk), NativeFinding.resolved_cve.in_(cve_chunk)] if cve_chunk
                          else [])
            if adv_chunk:
                conditions.append(NativeFinding.advisory_id.in_(adv_chunk))
            rows = (session.query(NativeFinding).options(undefer(NativeFinding.tags))
                    .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                    .filter(NativeTest.environment_id == env, NativeFinding.derived_kind.is_(None), or_(*conditions)))
            for finding in rows:
                seen[finding.id] = finding

        def jdk_vendors(env=env):
            return _jdk_vendors(session, env, cache)

        for target in env_targets:
            wanted_ids = {a.upper() for a in target['advisory_ids']}
            for finding in sorted(seen.values(), key=lambda f: f.id):
                if not (_finding_cves(finding) == target['cve']
                        or (finding.advisory_id or '').strip().upper() in wanted_ids):
                    continue
                state = _finding_state(finding)
                if state is None or not _same_package(finding, target, jdk_vendors):
                    continue
                target['scanner_finding_ids'].append(finding.id)
                target['scanner_findings'].append((finding, state))
                if _STATE_RANK[state] > _STATE_RANK.get(target['scanner_state'], 0):
                    target['scanner_state'] = state
            target['scanner_finding_ids'].sort()


def eligible(result):
    """The targets a pass would open: no reason against them."""
    return [t for t in result['targets'].values() if t['reason'] is None]


# -- the finding --------------------------------------------------------------------------------------------------------

def _internal_severity(session, advisory_ids):
    """(severity, CVSS score or None) the published internal advisories among `advisory_ids` give (INV-03 K3): the
    highest of their severities (a severity written, else the one their CVSS score names), or None."""
    from models.native import NativeInternalAdvisory
    from services.cve_page_service import cvss_severity
    ids = sorted({a.strip().upper() for a in advisory_ids or () if is_internal_key(a)})
    if not ids:
        return None
    best = None
    for severity, score in session.query(NativeInternalAdvisory.severity, NativeInternalAdvisory.cvss_score).filter(
            NativeInternalAdvisory.advisory_id.in_(ids), NativeInternalAdvisory.status == 'published'):
        score = float(score) if score is not None else None
        severity = severity if severity in _SEVERITIES else (cvss_severity(score) if score is not None else '')
        if severity not in _SEVERITIES:
            continue
        if best is None or _SEVERITIES.index(severity) < _SEVERITIES.index(best[0]):
            best = (severity, score)
    return best


def severity_for(session, cve, cache=None, advisory_ids=()):
    """(severity, CVSS score or None, unrated) of an Inventory Watch finding of `cve` (K6, INV-03 K3): the merged
    record's first scored CVSS entry (NVD first, `cve_record_service.load_record`; never read for an `INT-` key, which
    is no CVE), else the severity of a published internal advisory among `advisory_ids`, else the highest severity of
    an open scanner finding of the CVE anywhere in the installation, else Medium, unrated."""
    from models.native import NativeFinding
    from services.cve_page_service import cvss_severity
    from services.cve_record_service import load_record
    from services.findings_service import FindingsService
    cache = {} if cache is None else cache
    internal_ids = tuple(sorted({a.strip().upper() for a in advisory_ids or () if is_internal_key(a)}))
    cache_key = (cve, internal_ids) if internal_ids else cve
    if cache_key in cache:
        return cache[cache_key]
    score = None
    if not is_internal_key(cve):
        record = load_record(session, cve)
        score = next((entry.score for entry in record.cvss or [] if entry.score is not None), None)
    severity = cvss_severity(score) if score is not None else ''
    internal = None if severity in _SEVERITIES else _internal_severity(session, internal_ids)
    if severity in _SEVERITIES:
        result = (severity, score, False)
    elif internal is not None:
        result = (internal[0], internal[1], False)
    else:
        found = {sev for (sev,) in session.query(NativeFinding.severity).filter(
            NativeFinding.derived_kind.is_(None), FindingsService._robust_active_filter(),
            derived._same_identity_filter(cve)).distinct()}
        best = next((sev for sev in _SEVERITIES if sev in found), None)
        result = (best, None, False) if best else ('Medium', None, True)
    cache[cache_key] = result
    return result


def _date_text(value):
    return value.isoformat() if value else 'an unknown date'


def internal_ids_of(target):
    """The internal advisory ids (`INT-<id>`) among a target's advisory ids, in order."""
    return [a for a in target.get('advisory_ids') or () if is_internal_key(a)]


def _internal_titles(session, ids):
    """{INT-<id>: title} of the internal advisories `ids` name. One SELECT; none without an id."""
    if not ids:
        return {}
    from models.native import NativeInternalAdvisory
    return dict(session.query(NativeInternalAdvisory.advisory_id, NativeInternalAdvisory.title)
                .filter(NativeInternalAdvisory.advisory_id.in_(sorted(set(ids)))))


def _origin(target, internal_titles=None):
    """The first sentence: who created the finding, and from which internal advisory when one opened it (INV-03)."""
    internal = internal_ids_of(target)
    if target.get('cna_signal'):
        return 'Created by Inventory Watch from CNA affected data through an approved package mapping.'
    if not internal:
        return 'Created by Inventory Watch.'
    titles = internal_titles or {}
    named = [f"{a} '{str(titles[a])[:200]}'" if titles.get(a) else a for a in internal]
    return f"Created by Inventory Watch from internal advisory {', '.join(named)}."


def _description(target, others=(), internal_titles=None):
    """Fixed sentences the application writes; the names are the listed names, the summary is the advisory's."""
    advisories = ', '.join(target['advisory_ids']) or target['cve']
    ranges = '; '.join(target['ranges']) or 'every version'
    text = (f"{_origin(target, internal_titles)} The component list of scan #{target.get('run_test_id')} "
            f"({target['scanner']}, dated {_date_text(target['scan_date'])}) holds {target['name']} "
            f"{target['version']}, which {advisories} put inside the vulnerable range of {target['cve']} ({ranges}). "
            f"This environment's own scan does not report it.")
    if 'all versions' in target['ranges']:
        # Only an internal advisory's own "every version" row gets here (K4 revised).
        text += ' The advisory names no range and no fixed version: every version is affected.'
    if target['scanner_ran_after_advisory']:
        text += (f"\n\nNot confirmed by {target['scanner']} (run {_date_text(target['scan_date'])}): that scan ran "
                 f"after the advisory was known and does not report the CVE.")
    if target.get('summary'):
        text += f"\n\nAdvisory summary: {str(target['summary'])[:500]}"
    if target['fixed_versions']:
        text += f"\n\nFixed in: {', '.join(target['fixed_versions'])}."
    if others:
        text += f"\n\nOther environments of this project that hold the same version: {', '.join(sorted(others))}."
    return text


def _mitigation(target):
    if target.get('cna_signal'):
        return 'Review the CNA record and the approved package mapping; no fix is inferred from this signal.'
    fix = derived.relevant_fix(target['ecosystem'], target['version'], target['fixed_versions'])
    if fix:
        return f"Upgrade {target['name']} to {fix} or later."
    if target['fixed_versions']:
        return f"Upgrade {target['name']} to a fixed version ({', '.join(target['fixed_versions'])})."
    return f"No fixed version of {target['name']} is published for {target['cve']} yet."


def build_finding(session, target, project, *, test_id=None, others=(), severity_cache=None):
    """The finding `target` would be, not added to the session. Its SLA starts on the day it is made (as ADV-28's
    absent kind, owner decision t53: the project did not know before); KEV and EPSS come from the live `n_vuln_intel`
    row, so `recompute_finding_priority` makes a KEV CVE urgent like any finding."""
    from models.native import NativeFinding, NativeVulnIntel
    from services.dedup_service import DedupService
    from services.priority_service import recompute_finding_priority
    from services.sla_service import SLAService
    severity, score, unrated = severity_for(session, target['cve'], severity_cache,
                                            advisory_ids=target.get('advisory_ids') or ())
    internal = internal_ids_of(target)
    os_package = is_os_package_target(target)
    # INV-06: an OS package's finding is an `os-package` one, like Trivy's own (`os_identity.is_os_package_finding`),
    # with the distribution its ecosystem key names, so the classifier, No-Fix and the advisory judge read it as one.
    tags = ([OS_PACKAGE_TAG if os_package else 'sca', derived.DERIVED_TAG, TAG] + ([INTERNAL_TAG] if internal else [])
            + [f"ecosystem:{target['ecosystem']}"] + ([UNRATED_TAG] if unrated else []))
    if target.get('cna_signal'):
        from services.cna_package_service import SIGNAL_TAG
        tags.append(SIGNAL_TAG)
    today = SLAService.today()
    finding = NativeFinding(
        test_id=test_id,
        title=f"{target['cve']}: {target['name']} {target['version']}"[:511],
        severity=severity, description=_description(target, others, _internal_titles(session, internal)),
        mitigation=_mitigation(target),
        refs='\n'.join(target['urls']) or None,
        active=True, verified=False, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
        is_manual=False, under_review=False, date=today,
        component_name=target['name'][:200], component_version=target['version'][:100],
        # INV-03 K5: a target keyed by an internal advisory's INT- id has no CVE; its id is the advisory_id.
        cve=None if is_internal_key(target['cve']) else target['cve'],
        advisory_id=(target['advisory_id'] or '')[:50] or None, cvssv3_score=score,
        unique_id_from_tool=target['uid'], hash_code=target['hash'],
        hash_algorithm=DedupService.HASH_ALGORITHM_VERSION, tags=tags, derived_kind=KIND,
        derived_from_finding_ids=[], kev_listed=False,
    )
    if os_package:
        from services.advisory_ecosystems import os_of_ecosystem
        finding.os_family, finding.os_release = os_of_ecosystem(target['ecosystem'])
    intel = session.get(NativeVulnIntel, target['cve'])
    if intel is not None:
        finding.epss_score = intel.epss_score
        finding.kev_listed = bool(intel.kev_listed)
    finding.sla_start_date = today
    if project is not None:
        days = SLAService.get_sla_days(finding.severity, project.id, session=session)
        if days is not None:
            finding.sla_expiration_date = SLAService.deadline_from_days(finding, days)
        recompute_finding_priority(finding, project, session=session)
    return finding


def _record_unconfirmed(session, finding, test_id, scan_date, scanner, *, cve, name, version):
    """One unconfirmed run (K12): a lifecycle event the count reads, and the note people read. Uncommitted."""
    from models.native import NativeNote
    from services.finding_state_service import record_lifecycle_event
    label = f'Not confirmed by {scanner} (run {_date_text(scan_date)})'
    record_lifecycle_event(
        session, finding.id, EVENT_UNCONFIRMED, actor_name=SYSTEM_ACTOR_NAME, actor_email=SYSTEM_ACTOR_EMAIL,
        reason=label, payload={'test_id': test_id, 'scanner': scanner, 'scan_date': _date_text(scan_date)},
        destinations=[])
    session.add(NativeNote(entry=f'{label}: that run lists {name} {version} and does not report {cve}.',
                           date=_now(), private=False, finding_id=finding.id))


def open_target(session, target, *, actor=None, retro_run_id=None, detail_suffix='', trigger='nightly', others=(),
                severity_cache=None):
    """Open the finding `target` stands for, or return the one already there (open, closed or withdrawn: the same uid
    is never a second row, so a person's decision on it stands). Every creating path comes here.

    Returns (finding, created, staged audit entry or None). Nothing is committed. Under the environment's derived
    stream lock (ADV-14's, shared by every derived kind) the existing row is looked up first; the partial unique index
    `uq_n_finding_derived_uid` (migration 199) holds a writer that did not take the lock."""
    from sqlalchemy.exc import IntegrityError
    from models.native import NativeProject
    from services.finding_state_service import record_lifecycle_event
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import log_action
    actor = actor or _actor()
    derived._lock_environment(session, target['environment_id'])
    test = derived.derived_test(session, target['environment_id'])
    found = derived._derived_in_test(session, test.id, target['uid'])
    if found is not None:
        return found, False, None
    project = session.get(NativeProject, target['project_id']) if target.get('project_id') else None
    finding = build_finding(session, target, project, test_id=test.id, others=others, severity_cache=severity_cache)
    try:
        with session.begin_nested():
            session.add(finding)
            session.flush()
    except IntegrityError as exc:
        if not _is_unique_violation(exc):
            raise
        found = derived._derived_in_test(session, test.id, target['uid'])
        if found is None:
            raise
        return found, False, None
    payload = {'uid': target['uid'], 'component_ids': list(target.get('component_ids') or [])[:50],
               'advisory_ids': list(target['advisory_ids'])[:20], 'inventory_test_id': target.get('run_test_id'),
               'scanner': target['scanner'], 'scan_date': _date_text(target['scan_date']), 'trigger': trigger,
               'ecosystem': target['ecosystem'], 'ranges': list(target['ranges'])[:10],
               'fixed_versions': list(target['fixed_versions'])[:10],
               'unconfirmed_runs': target.get('unconfirmed_runs', 0)}
    if retro_run_id is not None:
        payload['retro_run_id'] = retro_run_id
    record_lifecycle_event(
        session, finding.id, EVENT_CREATED, new_state='active', actor_name=SYSTEM_ACTOR_NAME,
        actor_email=SYSTEM_ACTOR_EMAIL,
        reason=(f"Created by Inventory Watch: {target['name']} {target['version']} in the component list of scan "
                f"#{target.get('run_test_id')} is affected by {target['cve']}"),
        payload=payload, destinations=[])
    if target['scanner_ran_after_advisory'] and target.get('run_test_id') is not None:
        # K12: a match from a list scanned after the advisory was known starts as one unconfirmed run.
        _record_unconfirmed(session, finding, target['run_test_id'], target['scan_date'], target['scanner'],
                            cve=target['cve'], name=target['name'], version=target['version'])
    entry = log_action(
        'inventory_match_finding_created', target_type='finding', target_id=finding.id,
        detail=(f"Inventory Watch finding #{finding.id} opened on {target['name']} {target['version']} "
                f"({target['ecosystem']}) for {target['cve']} ({', '.join(target['advisory_ids'][:5])}; "
                f"{target['uid']}), from the component list of scan #{target.get('run_test_id')}, trigger {trigger}."
                f"{detail_suffix}"),
        session=session, commit=False, actor=actor)
    return finding, True, entry


def _other_environments(session, targets):
    """{(project id, uid): {environment id: name}} of every target, for the read-only list on the finding."""
    from models.native import NativeEnvironment
    envs = sorted({t['environment_id'] for t in targets})
    names = dict(session.query(NativeEnvironment.id, NativeEnvironment.name)
                 .filter(NativeEnvironment.id.in_(envs))) if envs else {}
    by_key = {}
    for target in targets:
        by_key.setdefault((target['project_id'], target['uid']), {})[target['environment_id']] = (
            names.get(target['environment_id']) or f"#{target['environment_id']}")
    return by_key


def create_findings(session, *, settings=None, environment_ids=None, trigger='nightly', advisory_ids=None):
    """Open the findings the evaluation calls for. Nothing at all while the switch is off. One transaction per
    environment, in environment id order: an environment's opens commit together and its derived stream lock is
    released before the next one is taken, so the first pass over a large install never holds every environment's
    lock (and with it every import's derived step) until one closing commit. Each finding with its lifecycle event and
    its audit row under the system actor. No notification (K2). An environment that fails is rolled back alone and
    counted. Returns {'enabled', 'created', 'existing', 'failed', 'finding_ids'}.

    `advisory_ids` (INV-03 K2): only the targets of these advisories' rows (an internal advisory's publication)."""
    from utils.audit import forward_audit
    result = {'enabled': enabled(settings), 'created': 0, 'existing': 0, 'failed': 0, 'finding_ids': []}
    if not result['enabled']:
        return result
    evaluation = evaluate(session, environment_ids=environment_ids, count_no_cve=False, advisory_ids=advisory_ids)
    others_by_key = _other_environments(session, evaluation['targets'].values())
    by_environment = {}
    for target in eligible(evaluation):
        by_environment.setdefault(target['environment_id'], []).append(target)
    # The evaluation only read; end its transaction so each environment's lock lives in a transaction of its own.
    session.commit()
    severity_cache = {}
    for environment_id in sorted(by_environment):
        staged, created_ids, existing = [], [], 0
        try:
            for target in sorted(by_environment[environment_id], key=lambda t: t['uid']):
                if not target.get('project_id'):
                    existing += 1
                    continue
                others = [name for env, name in others_by_key.get((target['project_id'], target['uid']), {}).items()
                          if env != environment_id]
                finding, created, entry = open_target(session, target, trigger=trigger, others=others,
                                                      severity_cache=severity_cache)
                if not created:
                    existing += 1
                    continue
                staged.append(entry)
                created_ids.append(finding.id)
            session.commit()
        except Exception as exc:
            session.rollback()
            logger.error('Inventory Watch: opening findings in environment #%s failed (%s)', environment_id,
                         type(exc).__name__)
            result['failed'] += 1
            continue
        result['existing'] += existing
        result['created'] += len(created_ids)
        result['finding_ids'].extend(created_ids)
        for entry in staged:
            forward_audit(entry)
    return result


# -- the lifecycle ------------------------------------------------------------------------------------------------------

def _advisory_rows(session, cve, ecosystem, package_key, cache):
    """Today's advisory rows of `cve` for the package (OSV, GitHub and published internal advisories naming it), read
    once per (CVE, ecosystem) and run. For an `INT-` key (INV-03 K5) the rows of that internal advisory."""
    from models.native import NativeAdvisoryIntel
    from services.scan_component_service import component_key
    from sqlalchemy import or_
    key = ('rows', cve, ecosystem)
    if is_internal_key(cve):
        # INV-03 part 3: once a CVE is linked (`internal_advisory_service.relink_cve`) the advisory's rows are the
        # CVE's; its INT- key has none left, so a finding still keyed by it (a closed one beside the CVE's) never
        # reopens.
        which = [NativeAdvisoryIntel.advisory_id == cve.strip().upper(),
                 NativeAdvisoryIntel.source == INTERNAL_SOURCE,
                 or_(NativeAdvisoryIntel.cve.is_(None), NativeAdvisoryIntel.cve == '')]
    else:
        # SBOM-01-F2: a malicious-package record is MAL-01's, never this matcher's evidence.
        which = [NativeAdvisoryIntel.cve == cve, NativeAdvisoryIntel.source.in_(SOURCES),
                 ~NativeAdvisoryIntel.advisory_id.like(f'{MAL_PREFIX}%'), _internal_only_runtimes()]
    if key not in cache:
        cache[key] = [
            {'package_key': component_key(ecosystem, name), 'vulnerable_version_range': rng,
             'first_patched_version': fixed, 'affected_versions': listed,
             'first_known': first_known(published, created), 'internal': source == INTERNAL_SOURCE}
            for name, rng, fixed, listed, published, created, source in session.query(
                NativeAdvisoryIntel.package_name, NativeAdvisoryIntel.vulnerable_version_range,
                NativeAdvisoryIntel.first_patched_version, NativeAdvisoryIntel.affected_versions,
                NativeAdvisoryIntel.published_at, NativeAdvisoryIntel.created_at, NativeAdvisoryIntel.source)
            .filter(NativeAdvisoryIntel.ecosystem == ecosystem, *which)]
    return [row for row in cache[key] if row['package_key'] == package_key]


def _ecosystem_has_records(session, ecosystem, cache):
    """Whether the ecosystem still holds feed advisory rows with a CVE: an ecosystem whose feed data is gone (taken off
    the sync list, a failed load) withdraws nothing. Internal rows do not count: they say nothing about the feed."""
    from models.native import NativeAdvisoryIntel
    key = ('eco', ecosystem)
    if key not in cache:
        cache[key] = session.query(NativeAdvisoryIntel.id).filter(
            NativeAdvisoryIntel.ecosystem == ecosystem, *_feed_cve_filters()).first() is not None
    return cache[key]


def _advisory_fresh(session, cache):
    if 'fresh' not in cache:
        from services.cpe_check_service import advisory_ingest_stale
        stale, _last = advisory_ingest_stale(session)
        cache['fresh'] = not stale
    return cache['fresh']


def _scanner_findings_of(session, finding, parsed, cache=None):
    """[(scanner finding, state)] of the environment's scanner findings of the derived finding's CVE on its package at
    its version (`_mark_scanner_findings`, the matcher's own reading)."""
    cve, ecosystem, package_key, version = parsed
    target = {'environment_id': finding.test.environment_id, 'cve': cve.upper(),
              'advisory_ids': [finding.advisory_id] if finding.advisory_id else [], 'ecosystem': ecosystem,
              'package_key': package_key, 'version': version, 'name': finding.component_name or package_key,
              'scanner_state': None, 'scanner_finding_ids': []}
    _mark_scanner_findings(session, [target], cache)
    return target['scanner_findings']


def counted_runs(session, finding_id):
    """(test ids of every unconfirmed run ever recorded, test ids since the last reopening, the cycle) of one finding.
    The cycle is the id of its last `reopened` event (0 before any): a review case is opened once per cycle."""
    from models.native import NativeFindingLifecycleEvent as Event
    every, current, cycle = set(), [], 0
    rows = (session.query(Event.id, Event.event_type, Event.payload_json)
            .filter(Event.finding_id == finding_id, Event.event_type.in_((EVENT_UNCONFIRMED, 'reopened')))
            .order_by(Event.created_at, Event.id))
    for event_id, event_type, payload in rows:
        if event_type == 'reopened':
            current, cycle = [], event_id
            continue
        try:
            test_id = json.loads(payload or '{}').get('test_id')
        except ValueError:
            continue
        every.add(test_id)
        if test_id not in current:
            current.append(test_id)
    return every, current, cycle


def unconfirmed_count(session, finding_id):
    """K12: the unconfirmed runs since the finding was opened or last reopened."""
    return len(counted_runs(session, finding_id)[1])


def _new_unconfirmed_runs(session, finding, parsed, lists, rows, scanner_findings):
    """K12: the current lists of the environment that make one more unconfirmed run each: a scanner that covers the
    ecosystem, scanned after the advisory was known (the oldest first-known time of today's rows), listing the package
    at the version, not counted before, and with no scanner finding of the CVE in that run a person decided about."""
    from models.native import NativeScanComponent
    cve, ecosystem, package_key, version = parsed
    if is_internal_key(cve):
        # INV-03: an internal advisory without a CVE is one no scanner can report; its silence confirms nothing.
        return []
    # INV-03 part 3: a scanner's database comes from the feeds; an internal advisory's row (a CVE linked to it or not)
    # starts no scanner's clock, so only the feed rows of the CVE say since when a scanner could have known it.
    known = min((row['first_known'] for row in rows if row['first_known'] is not None and not row.get('internal')),
                default=None)
    if known is None or not lists:
        return []
    holding = {test_id for (test_id,) in session.query(NativeScanComponent.test_id).filter(
        NativeScanComponent.test_id.in_(sorted(lists)), NativeScanComponent.ecosystem == ecosystem,
        NativeScanComponent.package == package_key, NativeScanComponent.version == version).distinct()}
    if not holding:
        return []
    every, _current, _cycle = counted_runs(session, finding.id)
    decided = {f.test_id for f, state in scanner_findings if state == REASON_PERSON_DECIDED}
    runs = []
    for test_id, (scan_date, scanner) in sorted(_list_info(session, holding).items()):
        if test_id in every or test_id in decided or not scanner_covers(scanner, ecosystem):
            continue
        if scan_date is None or scan_date <= known.date():
            continue
        runs.append((test_id, scan_date, scanner))
    return runs


def list_is_fresh(session, finding, *, cache=None, now=None):
    """K3 for a reopening: whether a current list of the environment that holds the package at the finding's version
    was scanned within `scan_stream_service.DEFAULT_STALE_DAYS`, the rule creation applies (`evaluate`'s `stale`). A
    list older than that only previews, so it does not reopen either. Unknown (an unreadable uid, no list) is False."""
    from models.native import NativeScanComponent
    from services.scan_component_service import current_list_tests
    from services.scan_stream_service import DEFAULT_STALE_DAYS
    cache = {} if cache is None else cache
    parsed = derived.parse_uid(finding.unique_id_from_tool)
    if parsed is None:
        return False
    _cve, ecosystem, package_key, version = parsed
    environment_id = finding.test.environment_id
    lists_key = ('lists', environment_id)
    if lists_key not in cache:
        cache[lists_key] = current_list_tests(session, [environment_id]).get(environment_id, [])
    if not cache[lists_key]:
        return False
    holding = {test_id for (test_id,) in session.query(NativeScanComponent.test_id).filter(
        NativeScanComponent.test_id.in_(sorted(cache[lists_key])), NativeScanComponent.ecosystem == ecosystem,
        NativeScanComponent.package == package_key, NativeScanComponent.version == version).distinct()}
    dates = [scan_date for scan_date, _scanner in _list_info(session, holding).values() if scan_date is not None]
    return bool(dates) and max(dates) >= _stale_before(now or _now(), DEFAULT_STALE_DAYS)


def lifecycle_decision(session, finding, *, cache=None):
    """What today's evidence says about one Inventory Watch finding: (decision, detail). See the module docstring for
    the order. `keep` carries `affected` (the version is listed and affected: a closure of ours may reopen) and `runs`
    (the new unconfirmed runs, K12). Unknown is not permission: no list, an unreadable uid or a comparator that cannot
    tell keep the row as it is."""
    from services.cna_package_service import SIGNAL_TAG, package_ranges
    cna_signal = SIGNAL_TAG in (finding.tags or [])
    from services.scan_component_service import current_list_tests, versions_present
    cache = {} if cache is None else cache
    parsed = derived.parse_uid(finding.unique_id_from_tool)
    if parsed is None:
        return LIFECYCLE_KEEP, {'why': 'unreadable uid'}
    cve, ecosystem, package_key, version = parsed
    if cna_signal:
        rows = package_ranges(session, cve, ecosystem, package_key, cache)
        if not rows:
            return LIFECYCLE_KEEP, {'cna_signal': True, 'why': 'CNA record or approved mapping unavailable'}
    scanner_findings = [] if cna_signal else _scanner_findings_of(session, finding, parsed, cache)
    open_ones = [f for f, state in scanner_findings if state == REASON_SCANNER_REPORTS]
    if open_ones:
        return LIFECYCLE_VERIFIED, {'scanner_finding_id': open_ones[0].id}
    environment_id = finding.test.environment_id
    lists_key = ('lists', environment_id)
    if lists_key not in cache:
        cache[lists_key] = current_list_tests(session, [environment_id]).get(environment_id, [])
    present = versions_present(session, environment_id, ecosystem, package_key, cache[lists_key])
    if present is None:
        return LIFECYCLE_KEEP, {'why': 'no component list'}
    if cna_signal:
        detail = {'cna_signal': True, 'versions': sorted(present), 'runs': []}
        judgments = {v: record_affects(ecosystem, v, rows) for v in present}
        if None in judgments.values():
            return LIFECYCLE_KEEP, dict(detail, why='inventory version unreadable')
        if not any(judgments.values()):
            return LIFECYCLE_GONE, detail
        return LIFECYCLE_KEEP, dict(detail, affected=judgments.get(version) is True)
    if version not in present:
        # INV-11-F1: another version still inside the range, that nothing else tracks, keeps the finding open.
        at_risk = _versions_still_at_risk(session, finding, parsed, present, cache)
        if at_risk:
            return LIFECYCLE_KEEP, {'versions': sorted(present), 'moved_to': at_risk, 'runs': [],
                                    'why': 'version moved inside the vulnerable range'}
        return LIFECYCLE_GONE, {'versions': sorted(present)}
    rows = _advisory_rows(session, cve, ecosystem, package_key, cache)
    # INV-03: an internal advisory's own rows are written by a person, not a sync: their absence or narrowing is the
    # advisory's own word (withdrawn or edited), whatever the feed's freshness says. INV-06 K4: an OS package or a JDK
    # has no feed rows at all, so its rows are always a person's, with a CVE or without.
    internal = is_internal_key(cve) or ecosystem not in MATCH_ECOSYSTEMS
    if not rows:
        if internal or (_advisory_fresh(session, cache) and _ecosystem_has_records(session, ecosystem, cache)):
            return LIFECYCLE_WITHDRAWN, {}
        return LIFECYCLE_KEEP, {'why': 'advisory missing, not shown withdrawn'}
    judged = [r for r in rows if not _says_nothing(r)]
    verdict = record_affects(ecosystem, version, judged)
    if verdict is not True and len(judged) < len(rows):
        # K4 revised: a row that names no versions opens nothing, and its silence closes nothing either.
        return LIFECYCLE_KEEP, {'affected': False, 'runs': [], 'why': 'only a row that names no versions'}
    if verdict is False and (internal or _advisory_fresh(session, cache)):
        return LIFECYCLE_NARROWED, {'ranges': sorted({range_text(r) for r in rows})}
    runs = _new_unconfirmed_runs(session, finding, parsed, cache[lists_key], rows, scanner_findings)
    return LIFECYCLE_KEEP, {'affected': verdict is True, 'runs': runs}


def _versions_still_at_risk(session, finding, parsed, present, cache):
    """INV-11-F1: the versions of `present` (the lists' versions of the package; the finding's own is gone) that the
    advisory rows of the finding's key still affect, or that cannot be compared (unknown is not permission), and that
    nothing else tracks: no finding with that version's uid in the environment (any state: open, closed or withdrawn,
    it is that version's record) and no scanner finding of the CVE on it that is open or that a person decided.
    Sorted; empty when the rows are gone (withdrawn), name no versions, or affect none of them."""
    from models.native import NativeFinding, NativeTest
    cve, ecosystem, package_key, _version = parsed
    if not present:
        return []
    judged = [r for r in _advisory_rows(session, cve, ecosystem, package_key, cache) if not _says_nothing(r)]
    if not judged:
        return []
    environment_id = finding.test.environment_id
    at_risk = []
    for other in sorted(present):
        if record_affects(ecosystem, other, judged) is False:
            continue
        uid = derived.UID_PREFIX + '|'.join((cve, ecosystem, package_key, other))
        own_record = (session.query(NativeFinding.id).join(NativeTest, NativeTest.id == NativeFinding.test_id)
                      .filter(NativeTest.environment_id == environment_id,
                              NativeFinding.unique_id_from_tool == uid).first())
        if own_record is not None:
            continue
        states = {state for _f, state in _scanner_findings_of(session, finding, (cve, ecosystem, package_key, other),
                                                                cache)}
        if states & {REASON_SCANNER_REPORTS, REASON_PERSON_DECIDED}:
            continue
        at_risk.append(other)
    return at_risk


def _record_version_moved(session, finding, detail):
    """INV-11-F1: record once per set of versions and cycle (since the last reopening) that the finding's version left
    the lists for versions still at risk, so its history says why it stayed open. Uncommitted. Returns whether it was
    recorded."""
    from sqlalchemy import func
    from models.native import NativeFindingLifecycleEvent as Event
    from services.finding_state_service import record_lifecycle_event
    moved = sorted(detail.get('moved_to') or [])
    since = session.query(func.max(Event.id)).filter(Event.finding_id == finding.id,
                                                     Event.event_type == 'reopened').scalar() or 0
    for (payload,) in session.query(Event.payload_json).filter(
            Event.finding_id == finding.id, Event.event_type == EVENT_VERSION_MOVED, Event.id > since):
        try:
            if sorted(json.loads(payload or '{}').get('versions') or []) == moved:
                return False
        except ValueError:
            continue
    cve, _eco, key, version = derived.parse_uid(finding.unique_id_from_tool)
    package = finding.component_name or key
    record_lifecycle_event(
        session, finding.id, EVENT_VERSION_MOVED, actor_name=SYSTEM_ACTOR_NAME, actor_email=SYSTEM_ACTOR_EMAIL,
        decision_ref=_decision_ref(LIFECYCLE_GONE),
        reason=(f"The component lists of this environment no longer list {package} {version}; they list {package} "
                f"{', '.join(moved)}, still inside the vulnerable range of {cve} (or not comparable) and tracked by "
                f"no other finding. Inventory Watch keeps this finding open."),
        payload={'from': version, 'versions': moved}, destinations=[])
    return True


def _scanner_name(session, scanner_finding):
    from models.native import NativeScanTool, NativeTest
    name = (session.query(NativeScanTool.name).join(NativeTest, NativeTest.scan_tool_id == NativeScanTool.id)
            .filter(NativeTest.id == scanner_finding.test_id).scalar())
    return name or 'the scanner'


def _close_reason(finding, decision, detail):
    cve, _eco, key, version = derived.parse_uid(finding.unique_id_from_tool)
    package = finding.component_name or key
    if decision == LIFECYCLE_VERIFIED:
        return (f"{detail['scanner']} now reports {cve} on {package} {version} itself (finding "
                f"#{detail['scanner_finding_id']}). That finding is the record; this Inventory Watch finding closes as "
                f"its duplicate. Its history stays here.")
    if decision == LIFECYCLE_WITHDRAWN:
        return (f"No advisory names {cve} for {package} any more (the advisory was withdrawn or no longer lists the "
                f"package). Closed as out of scope by Inventory Watch.")
    if decision == LIFECYCLE_NARROWED:
        return (f"Today's advisory data no longer puts {package} {version} inside the vulnerable range of {cve} "
                f"({'; '.join(detail.get('ranges') or [])}). Closed as out of scope by Inventory Watch.")
    if decision == LIFECYCLE_UNCONFIRMED:
        return (f"Not confirmed by {detail['scanners']}, {detail['runs']} runs: those scans list {package} {version} "
                f"and do not report {cve}. Closed as out of scope by Inventory Watch "
                f"(INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED is on).")
    if detail.get('cna_signal') and detail.get('versions'):
        return (f"The current component lists hold {package} only at versions outside the CNA affected ranges "
                f"of {cve} ({', '.join(detail['versions'])}). Closed as mitigated by Inventory Watch.")
    now_at = ', '.join(detail.get('versions') or [])
    return (f"The component lists of this environment no longer list {package} {version}"
            + (f"; they list {package} {now_at}." if now_at else '; the package left them.')
            + ' Closed as mitigated by Inventory Watch.')


def _decision_ref(decision):
    return f'inventory_match:{decision}'


def _person_reopened(session, finding_id):
    """Whether anyone but this lifecycle reopened the finding: then closing it again is theirs to decide."""
    from models.native import NativeFindingLifecycleEvent
    return session.query(NativeFindingLifecycleEvent.id).filter(
        NativeFindingLifecycleEvent.finding_id == finding_id, NativeFindingLifecycleEvent.event_type == 'reopened',
        (NativeFindingLifecycleEvent.actor_email.is_(None))
        | (NativeFindingLifecycleEvent.actor_email != SYSTEM_ACTOR_EMAIL)).first() is not None


def closed_by_lifecycle(session, finding):
    """The decision of this lifecycle's own closure the finding is in, when it may reopen it (`package_gone`,
    `record_withdrawn`, `record_narrowed`, and K11's `scanner_verified` once the scanner itself closed the finding that
    verified it: `_scanner_closed_it`), else None. A person's decision (false positive, risk acceptance, a duplicate,
    their own out of scope or mitigation) and K12's close are never reopened here."""
    from models.native import NativeFindingLifecycleEvent as Event
    if finding.false_p or finding.risk_accepted:
        return None
    last = (session.query(Event)
            .filter(Event.finding_id == finding.id, Event.event_type.notin_(_INFO_EVENTS))
            .order_by(Event.created_at.desc(), Event.id.desc()).first())
    if last is None or last.actor_email != SYSTEM_ACTOR_EMAIL:
        return None
    if finding.duplicate:
        if (last.decision_ref == _decision_ref(LIFECYCLE_VERIFIED) and last.event_type == 'duplicate'
                and not finding.out_of_scope and finding.mitigated is None
                and _scanner_closed_it(session, finding, last)):
            return LIFECYCLE_VERIFIED
        return None
    for decision in _REOPENABLE:
        if last.decision_ref == _decision_ref(decision):
            expected = 'mitigated' if decision == LIFECYCLE_GONE else 'out_of_scope'
            if last.event_type != expected:
                return None
            if decision == LIFECYCLE_GONE and finding.mitigated is None:
                return None
            if decision != LIFECYCLE_GONE and not finding.out_of_scope:
                return None
            return decision
    return None


def _close_hold(session, finding):
    """Why an automatic out-of-scope close of this module must not take `finding`, or None. A person verified it
    (`verified`, the person's own statement that the finding is real), or `threat_intel_service.kev_or_urgent_blocker`
    holds it (KEV, urgent, or an intel lookup that failed: the rule no automatic close may skip)."""
    from services.threat_intel_service import kev_or_urgent_blocker, verified_blocker
    return verified_blocker(finding) or kev_or_urgent_blocker(finding, session=session)


def _record_close_held(session, finding, decision, why):
    """Record once per decision, reason and cycle (since the last reopening) that the close `decision` was held back
    and why: an informational lifecycle event nobody is notified of. Uncommitted. Returns whether it was recorded."""
    from sqlalchemy import func
    from models.native import NativeFindingLifecycleEvent as Event
    from services.finding_state_service import record_lifecycle_event
    since = session.query(func.max(Event.id)).filter(Event.finding_id == finding.id,
                                                     Event.event_type == 'reopened').scalar() or 0
    for (payload,) in session.query(Event.payload_json).filter(
            Event.finding_id == finding.id, Event.event_type == EVENT_CLOSE_HELD,
            Event.decision_ref == _decision_ref(decision), Event.id > since):
        try:
            if json.loads(payload or '{}').get('why') == why:
                return False
        except ValueError:
            continue
    held_by = ('a person verified this finding' if why == HELD_VERIFIED
               else f'an automatic close never takes a KEV or urgent finding ({why})')
    record_lifecycle_event(
        session, finding.id, EVENT_CLOSE_HELD, actor_name=SYSTEM_ACTOR_NAME, actor_email=SYSTEM_ACTOR_EMAIL,
        decision_ref=_decision_ref(decision),
        reason=f'Inventory Watch would close this finding ({decision}) and did not: {held_by}.',
        payload={'decision': decision, 'why': why}, destinations=[])
    return True


def _lock_unchanged(session, finding_id, seen):
    """The finding under its row lock (`SELECT ... FOR UPDATE`, read afresh), when its state is still `seen` (the
    `_state_seen` the decision was made against); else None: a person or another path changed it meanwhile."""
    from models.native import NativeFinding
    finding = (session.query(NativeFinding).filter(NativeFinding.id == finding_id)
               .populate_existing().with_for_update().first())
    if finding is None or _state_seen(finding) != seen:
        return None
    return finding


def _state_seen(finding):
    """What a lifecycle decision assumes about the finding: its flags and its state version (bumped by every
    transition through the state service)."""
    return (bool(finding.active), finding.mitigated is None, bool(finding.false_p), bool(finding.risk_accepted),
            bool(finding.out_of_scope), bool(finding.duplicate), bool(finding.verified),
            int(finding.state_version or 0), finding.derived_kind)


def _review_resolved_by_person(session, finding_id, cycle):
    """Whether a person resolved this cycle's review case (they decided to keep the finding): the automatic close
    (K12 with the second switch on) then holds back."""
    from models.native import NativeReviewCase
    from services.review_case_service import TYPE_INVENTORY_UNCONFIRMED, build_case_key
    case = (session.query(NativeReviewCase)
            .filter(NativeReviewCase.case_key == build_case_key(TYPE_INVENTORY_UNCONFIRMED, finding_id,
                                                                  _review_source_ref(cycle))).first())
    # This module only ever dismisses its cases (`supersede_cases`: no `resolved_by_id`); anything else closed it.
    return case is not None and not case.is_open and (case.status == NativeReviewCase.STATUS_RESOLVED
                                                       or case.resolved_by_id is not None)


def _review_source_ref(cycle):
    return f'unconfirmed:{int(cycle)}'


def _dismiss_review(session, finding_id, reason):
    from services.review_case_service import TYPE_INVENTORY_UNCONFIRMED, supersede_cases
    supersede_cases(session, finding_id, TYPE_INVENTORY_UNCONFIRMED, reason=reason)


def _unconfirmed_scanners(session, finding_id):
    """The scanner names of the unconfirmed runs since the last reopening, in order."""
    from models.native import NativeFindingLifecycleEvent as Event
    _every, current, cycle = counted_runs(session, finding_id)
    names = []
    rows = (session.query(Event.payload_json)
            .filter(Event.finding_id == finding_id, Event.event_type == EVENT_UNCONFIRMED, Event.id > cycle)
            .order_by(Event.created_at, Event.id))
    for (payload,) in rows:
        try:
            name = json.loads(payload or '{}').get('scanner')
        except ValueError:
            continue
        if name and name not in names:
            names.append(name)
    return ', '.join(names) or 'the scanner', len(current), cycle


def _verify(session, finding, detail, stats):
    """K11: the scanner's finding becomes the record; this one closes as its duplicate, linked both ways."""
    from models.native import NativeFinding, NativeNote
    from services.finding_state_service import record_lifecycle_event, transition_finding_status
    from utils.audit import log_action
    # Re-read under its row lock: the decision saw it open; a person may have closed it since.
    scanner_finding = (session.query(NativeFinding).filter(NativeFinding.id == detail['scanner_finding_id'])
                       .populate_existing().with_for_update().first())
    if scanner_finding is None or _finding_state(scanner_finding) != REASON_SCANNER_REPORTS:
        stats['changed_meanwhile'] += 1
        return False
    detail['scanner'] = _scanner_name(session, scanner_finding)
    first_found = finding.date or (finding.created.date() if getattr(finding, 'created', None) else None)
    ok, error = transition_finding_status(
        session, finding.id, 'duplicate', True, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
        actor_name=SYSTEM_ACTOR_NAME, reason=_close_reason(finding, LIFECYCLE_VERIFIED, detail),
        decision_ref=_decision_ref(LIFECYCLE_VERIFIED), commit=False)
    if not ok:
        raise RuntimeError(error)
    finding.duplicate_of_id = scanner_finding.id
    finding.duplicate_detected_at = _now()
    text = (f"First found by Inventory Watch on {_date_text(first_found)}; verified by {detail['scanner']}. "
            f"Inventory Watch finding #{finding.id} closed as this finding's duplicate.")
    session.add(NativeNote(entry=text, date=_now(), private=False, finding_id=scanner_finding.id))
    record_lifecycle_event(
        session, scanner_finding.id, EVENT_VERIFIED, actor_name=SYSTEM_ACTOR_NAME, actor_email=SYSTEM_ACTOR_EMAIL,
        reason=text, payload={'inventory_match_finding_id': finding.id, 'first_found': _date_text(first_found),
                              'scanner': detail['scanner']}, destinations=[])
    log_action('inventory_match_finding_verified', target_type='finding', target_id=scanner_finding.id,
               detail=(f"Finding #{scanner_finding.id} ({detail['scanner']}) verifies Inventory Watch finding "
                       f"#{finding.id} ({finding.unique_id_from_tool}), first found on {_date_text(first_found)}; "
                       f"#{finding.id} closed as its duplicate."),
               session=session, commit=False, actor=_actor())
    stats['verified'] += 1
    return True


def _unverify(session, finding, stats):
    """K11's way back (`closed_by_lifecycle` returned `scanner_verified`): the scanner finding that was the record was
    closed by its own scanner while the fresh inventory still lists the affected version, so the risk is on no open
    finding any more. This one reopens: `duplicate` cleared through the state service (its lifecycle event and audit
    row), the link dropped, a note on both findings and an audit row naming the scanner finding."""
    from models.native import NativeNote
    from services.finding_state_service import transition_finding_status
    from utils.audit import log_action
    scanner_finding_id = finding.duplicate_of_id
    cve, _eco, key, version = derived.parse_uid(finding.unique_id_from_tool)
    package = finding.component_name or key
    reason = (f"Finding #{scanner_finding_id}, which verified this one, was closed by its scanner while the component "
              f"lists of this environment still list {package} {version} inside the vulnerable range of {cve}: "
              f"reopened by Inventory Watch.")
    ok, error = transition_finding_status(
        session, finding.id, 'duplicate', False, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
        actor_name=SYSTEM_ACTOR_NAME, reason=reason, decision_ref=_decision_ref(LIFECYCLE_VERIFIED),
        expected_active=False, commit=False)
    if not ok:
        raise RuntimeError(error)
    finding.duplicate_of_id = None
    finding.duplicate_detected_at = None
    session.add(NativeNote(entry=reason, date=_now(), private=False, finding_id=finding.id))
    session.add(NativeNote(entry=(f'Closed by its scanner while Inventory Watch still sees {package} {version} in the '
                                  f'component lists; Inventory Watch finding #{finding.id} reopened.'),
                           date=_now(), private=False, finding_id=scanner_finding_id))
    log_action('inventory_match_finding_reopened', target_type='finding', target_id=finding.id,
               detail=(f"Inventory Watch finding #{finding.id} ({finding.unique_id_from_tool}) reopened: finding "
                       f"#{scanner_finding_id}, which verified it, was closed by its scanner."),
               session=session, commit=False, actor=_actor())
    stats['reopened'] += 1
    return True


def _unconfirmed_step(session, finding, detail, stats, auto_close):
    """K12 for an open finding the evidence keeps: record the new unconfirmed runs, then at two since the last
    reopening open this cycle's review case, or close it with the second switch on. A finding a person reopened is
    marked but never sent on, and a review case a person resolved holds the close back. With the second switch on, a
    KEV or urgent finding (`kev_or_urgent_blocker`) or one a person verified is not closed: it goes to review as with
    the switch off, and an `inventory_match_close_held` event records why."""
    from models.native import NativeReviewCase
    from services.finding_state_service import transition_finding_status
    from services.review_case_service import TYPE_INVENTORY_UNCONFIRMED, build_case_key, open_case
    cve, _eco, key, version = derived.parse_uid(finding.unique_id_from_tool)
    for test_id, scan_date, scanner in detail.get('runs') or []:
        _record_unconfirmed(session, finding, test_id, scan_date, scanner, cve=cve,
                            name=finding.component_name or key, version=version)
        stats['unconfirmed'] += 1
    session.flush()
    scanners, count, cycle = _unconfirmed_scanners(session, finding.id)
    if count < UNCONFIRMED_REVIEW_RUNS:
        return False
    if _person_reopened(session, finding.id):
        stats['held_by_person'] += 1
        return bool(detail.get('runs'))
    held = None
    if auto_close:
        if _review_resolved_by_person(session, finding.id, cycle):
            stats['held_by_person'] += 1
            return bool(detail.get('runs'))
        held = _close_hold(session, finding)
        if held is not None:
            # KEV, urgent or verified by a person: no automatic close; the finding goes to review as with the
            # second switch off, and the history says why.
            _record_close_held(session, finding, LIFECYCLE_UNCONFIRMED, held)
            stats['close_held'] += 1
    if auto_close and held is None:
        reason = _close_reason(finding, LIFECYCLE_UNCONFIRMED, {'scanners': scanners, 'runs': count})
        ok, error = transition_finding_status(
            session, finding.id, 'out_of_scope', True, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
            actor_name=SYSTEM_ACTOR_NAME, reason=reason, decision_ref=_decision_ref(LIFECYCLE_UNCONFIRMED),
            expected_active=True, commit=False)
        if not ok:
            raise RuntimeError(error)
        _dismiss_review(session, finding.id, 'Inventory Watch closed the finding: not confirmed, '
                                             f'{count} runs (automatic close is on).')
        stats['auto_closed'] += 1
        return True
    case_key = build_case_key(TYPE_INVENTORY_UNCONFIRMED, finding.id, _review_source_ref(cycle))
    if session.query(NativeReviewCase.id).filter(NativeReviewCase.case_key == case_key).first() is not None:
        # One case per cycle: open, or decided by a person (a resolved key is never reopened).
        return bool(detail.get('runs'))
    open_case(session, finding.id, TYPE_INVENTORY_UNCONFIRMED,
              f'Not confirmed by {scanners}, {count} runs: does {cve} affect {finding.component_name or key} '
              f'{version} here?',
              detail=(f'Inventory Watch opened this finding from a component list. {count} runs of a scanner that '
                      f'reads the ecosystem listed the package at this version and did not report the CVE. Keep it '
                      f'(resolve the case), or close the finding.'),
              source_ref=_review_source_ref(cycle))
    stats['review'] += 1
    return True


def lifecycle_pass(session, *, environment_ids=None, settings=None):
    """Close, verify, mark and reopen Inventory Watch findings on today's evidence (`lifecycle_decision`), whatever
    INVENTORY_MATCH_FINDINGS_ENABLED says.

    Through `finding_state_service.transition_finding_status` as the system actor, each change with its lifecycle
    event, note and audit row, committed alone. Withdrawn and narrowed closures are applied only when they are at most
    `WITHDRAWN_CLOSE_MAX` together. A finding a person reopened is never closed again. Every out-of-scope close
    (withdrawn, narrowed, K12) asks `_close_hold` first: KEV, urgent (`kev_or_urgent_blocker`) and a person's
    verification keep the finding open. Decisions are made first and acted on later, each under the finding's row
    lock and only while its state is still the one the decision saw (`_lock_unchanged`). A reopening needs a fresh
    list (`list_is_fresh`, K3). Returns counts."""
    from services.cna_package_service import SIGNAL_TAG
    from models.native import NativeFinding, NativeTest
    from services.finding_state_service import transition_finding_status
    from services.findings_service import FindingsService
    from utils.async_sync import trigger_finding_sync
    stats = {'checked': 0, 'verified': 0, 'mitigated': 0, 'withdrawn': 0, 'narrowed': 0, 'withdrawn_held': 0,
             'reopened': 0, 'kept': 0, 'held_by_person': 0, 'unconfirmed': 0, 'review': 0, 'auto_closed': 0,
             'close_held': 0, 'changed_meanwhile': 0, 'reopen_stale': 0, 'failed': 0, 'kept_still_affected': 0}
    query = session.query(NativeFinding.id).filter(NativeFinding.derived_kind == KIND)
    if environment_ids is not None:
        query = (query.join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .filter(NativeTest.environment_id.in_(sorted(set(environment_ids)))))
    ids = [fid for (fid,) in query.order_by(NativeFinding.id)]
    if not ids:
        return stats
    open_ids = {fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.id.in_(ids), FindingsService._robust_active_filter())}
    auto_close = auto_close_enabled(settings)
    cache, plan, internal_keyed = {}, [], set()
    for finding_id in ids:
        finding = session.get(NativeFinding, finding_id)
        if finding is None or finding.derived_kind != KIND:
            continue
        stats['checked'] += 1
        parsed_uid = derived.parse_uid(finding.unique_id_from_tool) or ('', '')
        # INV-06 K4: an OS package's or a JDK's finding comes from internal rows only, with a CVE or without.
        if is_internal_key(parsed_uid[0]) or (parsed_uid[1] and parsed_uid[1] not in MATCH_ECOSYSTEMS):
            internal_keyed.add(finding_id)
        seen = _state_seen(finding)
        decision, detail = lifecycle_decision(session, finding, cache=cache)
        if finding_id in open_ids:
            if decision == LIFECYCLE_KEEP:
                plan.append((finding_id, 'keep', decision, detail, seen))
            elif _person_reopened(session, finding_id):
                stats['held_by_person'] += 1
            else:
                plan.append((finding_id, 'close', decision, detail, seen))
        elif decision == LIFECYCLE_KEEP and detail.get('affected'):
            own = closed_by_lifecycle(session, finding)
            if own is None:
                continue
            if not list_is_fresh(session, finding, cache=cache):
                # K3: a list creation would not open from does not reopen either.
                stats['reopen_stale'] += 1
                continue
            plan.append((finding_id, 'reopen', own, detail, seen))
    # INV-03: the bound guards against feed data that vanished; an internal advisory a person withdrew or narrowed is
    # a decision, so the closures of its own INT- keyed findings (and, INV-06, of every OS package and JDK finding)
    # are not held by it.
    bulk = [item for item in plan if item[1] == 'close' and item[2] in (LIFECYCLE_WITHDRAWN, LIFECYCLE_NARROWED)
            and item[0] not in internal_keyed]
    if len(bulk) > WITHDRAWN_CLOSE_MAX:
        logger.warning('Inventory Watch: %d findings would close because their advisory was withdrawn or narrowed, '
                       'above the bound of %d; none is closed, a person should look at the advisory data first.',
                       len(bulk), WITHDRAWN_CLOSE_MAX)
        stats['withdrawn_held'] = len(bulk)
        plan = [item for item in plan if item not in bulk]
    for finding_id, action, decision, detail, seen in plan:
        changed = True
        try:
            # Decided earlier, acted on now: re-read under the row lock and act only on the state the decision saw.
            finding = _lock_unchanged(session, finding_id, seen)
            if finding is None:
                session.rollback()
                stats['changed_meanwhile'] += 1
                continue
            if action == 'keep':
                moved = False
                if detail.get('moved_to'):
                    # INV-11-F1: the version moved inside the range; the finding stays open and its history says so.
                    stats['kept_still_affected'] += 1
                    moved = _record_version_moved(session, finding, detail)
                # Scanners cannot see CNA-only CVEs: even earlier unconfirmed events authorize no action.
                changed = False if SIGNAL_TAG in (finding.tags or []) else _unconfirmed_step(
                    session, finding, detail, stats, auto_close)
                changed = changed or moved
                if not changed:
                    stats['kept'] += 1
            elif action == 'close' and decision == LIFECYCLE_VERIFIED:
                changed = _verify(session, finding, detail, stats)
                if changed:
                    _dismiss_review(session, finding_id,
                                    'The scanner now reports the CVE itself; its finding is the record.')
            elif action == 'close':
                out_of_scope = decision in (LIFECYCLE_WITHDRAWN, LIFECYCLE_NARROWED)
                held = _close_hold(session, finding) if out_of_scope else None
                if held is not None:
                    # KEV, urgent or verified by a person: the finding stays open, and its history says why.
                    _record_close_held(session, finding, decision, held)
                    stats['close_held'] += 1
                    changed = False
                else:
                    ok, error = transition_finding_status(
                        session, finding_id, 'out_of_scope' if out_of_scope else 'active', out_of_scope,
                        actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
                        reason=_close_reason(finding, decision, detail), decision_ref=_decision_ref(decision),
                        expected_active=True, commit=False)
                    if not ok:
                        raise RuntimeError(error)
                    _dismiss_review(session, finding_id, 'Inventory Watch closed the finding.')
                    stats[{LIFECYCLE_WITHDRAWN: 'withdrawn', LIFECYCLE_NARROWED: 'narrowed'}.get(decision,
                                                                                                 'mitigated')] += 1
            elif decision == LIFECYCLE_VERIFIED:
                _unverify(session, finding, stats)
            else:
                cve, _eco, key, version = derived.parse_uid(finding.unique_id_from_tool)
                reason = (f"{finding.component_name or key} {version} is in a component list of this environment again "
                          f"and inside the vulnerable range of {cve}: reopened by Inventory Watch.")
                if decision == LIFECYCLE_GONE:
                    ok, error = transition_finding_status(
                        session, finding_id, 'active', True, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
                        actor_name=SYSTEM_ACTOR_NAME, reason=reason, expected_active=False, commit=False)
                else:
                    ok, error = transition_finding_status(
                        session, finding_id, 'out_of_scope', False, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
                        actor_name=SYSTEM_ACTOR_NAME, reason=reason, commit=False)
                if not ok:
                    raise RuntimeError(error)
                stats['reopened'] += 1
            session.commit()
        except Exception as exc:
            logger.error('Inventory Watch: lifecycle of finding #%s failed (%s)', finding_id, type(exc).__name__)
            session.rollback()
            stats['failed'] += 1
            continue
        if changed and action != 'keep':
            trigger_finding_sync(finding_id)
    return stats


# -- withdrawing (the RETRO undo) ---------------------------------------------------------------------------------------

def withdraw(session, finding, *, actor, actor_email, actor_name, reason):
    """Take one Inventory Watch finding back, uncommitted (`derived_finding_service.withdraw`: open -> out of scope,
    the kind becomes `inventory_match_withdrawn`, so no path opens its uid again and its lifecycle stops). Its open
    review case is dismissed. Returns the staged audit entries."""
    entries, _wrong = derived.withdraw(session, finding, actor=actor, actor_email=actor_email, actor_name=actor_name,
                                       reason=reason)
    _dismiss_review(session, finding.id, 'The Inventory Watch finding was withdrawn.')
    return entries


def _created_events(session, *, run_id=None):
    """(finding id, payload) of the `inventory_match_created` events, of one RETRO run when `run_id` is given."""
    from models.native import NativeFindingLifecycleEvent
    query = session.query(NativeFindingLifecycleEvent.finding_id, NativeFindingLifecycleEvent.payload_json).filter(
        NativeFindingLifecycleEvent.event_type == EVENT_CREATED)
    if run_id is not None:
        query = query.filter(NativeFindingLifecycleEvent.payload_json.like(f'%"retro_run_id": {int(run_id)}%'))
    for finding_id, payload in query:
        try:
            yield finding_id, json.loads(payload or '{}')
        except ValueError:
            continue


def findings_opened_by_run(session, run_id, component_id):
    """The findings RETRO run `run_id` opened for the component row `component_id`: what undoing that item takes back."""
    from models.native import NativeFinding
    ids = {fid for fid, payload in _created_events(session, run_id=run_id)
           if payload.get('retro_run_id') == run_id and component_id in (payload.get('component_ids') or [])}
    if not ids:
        return []
    return (session.query(NativeFinding)
            .filter(NativeFinding.id.in_(sorted(ids)), NativeFinding.derived_kind.in_((KIND, KIND_WITHDRAWN)))
            .order_by(NativeFinding.id).all())


# -- the nightly step and the import trigger ------------------------------------------------------------------------

def pass_needed(session, settings=None):
    """Whether there is anything to do: the switch is on, or an Inventory Watch finding is not withdrawn (its lifecycle
    runs whatever the switch says). Read before the claim, so an idle night records no run."""
    from models.native import NativeFinding
    if enabled(settings):
        return True
    return session.query(NativeFinding.id).filter(NativeFinding.derived_kind == KIND).first() is not None


def run_pass(session, *, settings=None, environment_ids=None, trigger='nightly'):
    """The lifecycle, then creation (nothing while off). No notification at creation (K2)."""
    lifecycle = lifecycle_pass(session, environment_ids=environment_ids, settings=settings)
    created = create_findings(session, settings=settings, environment_ids=environment_ids, trigger=trigger)
    return {'lifecycle': lifecycle, 'created': created}


def run_sweep(app=None):
    """The intel chain's step right after `malicious_package_sweep`: a daily claim across every worker, then
    `job_run('inventory_match_sweep')` around all of the work."""
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run

    def _execute():
        settings = app.config.get('SETTINGS_SERVICE') if app is not None else None
        if not pass_needed(db.session, settings):
            return None
        if not claim_date(db.session, SWEEP_JOB_NAME, utc_today()):
            logger.info("Inventory Watch: another worker already claimed today's run, skipping.")
            return None
        with job_run(SWEEP_JOB_NAME) as outcome:
            result = run_pass(db.session, settings=settings)
            lifecycle, created = result['lifecycle'], result['created']
            logger.info('Inventory Watch: lifecycle %s, created %s', lifecycle,
                        {k: v for k, v in created.items() if k != 'finding_ids'})
            outcome.report(succeeded=(created['created'] + lifecycle['verified'] + lifecycle['mitigated']
                                      + lifecycle['withdrawn'] + lifecycle['narrowed'] + lifecycle['reopened']
                                      + lifecycle['auto_closed'] + lifecycle['review']),
                           failed=lifecycle['failed'], processed=lifecycle['checked'] + created['created'])
            if lifecycle['withdrawn_held']:
                outcome.note(f"{lifecycle['withdrawn_held']} withdrawn or narrowed advisory closures held back (over "
                             f"{WITHDRAWN_CLOSE_MAX})")
            return result

    if app is not None:
        with app.app_context():
            return _execute()
    return _execute()


def trigger_import_check(app, environment_id):
    """After an import whose report kept a component inventory: the pass for that environment, in the background; the
    import does not wait. The gate is read first, in the importing thread, so an import while the switch is off and no
    finding is open starts no thread (`inventory_match_common.start_import_check`)."""
    from models import db
    start_import_check(
        app, environment_id, label='Inventory Watch', thread_name='inventory-watch-check',
        gate=lambda: pass_needed(db.session, app.config.get('SETTINGS_SERVICE')),
        run=lambda env: run_pass(db.session, settings=app.config.get('SETTINGS_SERVICE'), environment_ids=[env],
                                 trigger='import'))


# -- the switch -------------------------------------------------------------------------------------------------------

def latest_preview(session, *, now=None):
    """{'date', 'eligible', 'projects'} of the newest stored Retroactive actions preview of this kind that covers the
    whole installation (K13: a preview with a Project or Environment scope is a pilot's and is skipped, its count is
    not the installation's), when it was taken at most `PREVIEW_QUOTE_MAX_AGE` ago and its metrics are readable; else
    None. Reads the recent runs newest first, at most 50."""
    from models.retro import RetroRun
    from services.retro_inventory_matches import KIND_KEY
    now = now or _now()
    runs = (session.query(RetroRun.previewed_at, RetroRun.metrics_json)
            .filter(RetroRun.kind == KIND_KEY, RetroRun.metrics_json.isnot(None),
                    RetroRun.previewed_at >= now - PREVIEW_QUOTE_MAX_AGE)
            .order_by(RetroRun.previewed_at.desc(), RetroRun.id.desc()).limit(50).all())
    for run in runs:
        if run.previewed_at is None:
            continue
        try:
            metrics = json.loads(run.metrics_json or '{}')
            if metrics.get('scope'):
                continue
            return {'date': run.previewed_at.date(), 'eligible': int(metrics['eligible']),
                    'projects': int(metrics.get('projects') or 0)}
        except (ValueError, KeyError, TypeError, AttributeError):
            return None
    return None


def switch_confirmation(new_value):
    """The Advisory tab's confirmation text for INVENTORY_MATCH_FINDINGS_ENABLED (setting_registry `confirm_text`). On:
    the count of the latest Retroactive actions preview when it is at most `PREVIEW_QUOTE_MAX_AGE` old, with its date;
    else a request to run that preview first. Never an evaluation of the whole install inside the settings request.
    Off: how many Inventory Watch findings stay open (their lifecycle keeps running)."""
    from models import db
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    from services.settings_service import parse_bool
    if parse_bool(new_value, False):
        preview = latest_preview(db.session)
        if preview is None:
            return gettext('No recent preview: run the preview on the Retroactive actions page first to see how many '
                           'findings would be opened. No notification is sent when they are created; they join the '
                           'ordinary digests and reports.')
        return gettext('The preview of %(date)s on the Retroactive actions page counted %(num)s findings to open in '
                       '%(projects)s projects. No notification is sent when they are created; they join the ordinary '
                       'digests and reports.', date=_date_text(preview['date']), num=preview['eligible'],
                       projects=preview['projects'])
    count = (db.session.query(NativeFinding.id)
             .filter(NativeFinding.derived_kind == KIND, FindingsService._robust_active_filter()).count())
    return gettext('No new Inventory Watch findings will be opened. The %(num)s open ones stay.', num=count)


__all__ = ['CHUNK', 'MATCH_ECOSYSTEMS', 'REASONS', 'evaluate', 'eligible', 'reason_label', 'open_target',
           'lifecycle_pass', 'run_sweep', 'trigger_import_check']
