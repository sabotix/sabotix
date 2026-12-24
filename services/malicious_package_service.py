"""MAL-01: a known malicious package version in a project, opened as a Critical finding.

The nightly advisory fetch stores OSV's malicious-package records (`MAL-*`, from the OpenSSF malicious-packages
project) in `n_advisory_intel`, almost all without a CVE (`vuln_intel_service._parse_osv_record`: one row per affected
package, `vulnerable_version_range` NULL for "every version" (introduced 0, never fixed), `== x` per listed version for
a record without a CVE that lists versions only (at most `OSV_EXACT_VERSIONS_PER_RECORD_MAX` of them), `>= a, < b` for
a range; SBOM-01-F2: a range-less row of a record that lists its versions keeps them in `affected_versions`). No
scanner reports such a package: it has no CVE. This module compares the records with the component inventory the scan
reports carry (`scan_component_service`, migration 243).

**Matching** (`version_affected`, `evaluate`): a package in an environment's current inventory matches a record when
the ecosystem is the same (never across ecosystems), the package key is the same (`scan_component_service.component_key`
on both sides: PEP 503 for PyPI, `@scope/name` for npm, `group:artifact` for Maven) and the record affects the version:
a row with no range, no fixed version and no explicit list is every version; a range-less row with a list
(`affected_versions`) and `== x` are exactly those versions (the same text, or equal by the ecosystem's comparator);
a range is read by `no_fix_outcome.version_in_range` (PEP 440 for PyPI, Maven's order, SemVer otherwise).
A version the comparator cannot read is not a match: unknown never opens a Critical finding.

**The finding** (`build_finding`, `open_target`): one per (environment, MAL id, package, version), in the environment's
own stream (scan tool `Malicious package check`, test `Malicious packages`; `derived_finding_service.reserved_stream_
refusal` keeps uploads out of it), `derived_kind = 'malicious_package'`, tags `derived` and `malicious-package` (no AI
triage, no No-Fix, no automatic issue), severity Critical, `advisory_id` = the MAL id exactly as `n_advisory_intel`
stores it, risk level urgent (`priority_service` keeps it urgent on every recompute, and `threat_intel_service.
kev_or_urgent_blocker` refuses every automatic close or acceptance of it, whatever its stored risk level says).

**Lifecycle** (`lifecycle_pass`): closed as mitigated when no current inventory of the environment lists the package at
that version any more (an environment with no inventory left says nothing: kept); closed as out of scope when the
record is withdrawn (OSV withdrawal deletes its rows, `vuln_intel_service._delete_withdrawn_advisories`), only while the
advisory sync is fresh, the ecosystem still holds malicious-package rows, and at most `WITHDRAWN_CLOSE_MAX` a run;
reopened when this lifecycle closed it as mitigated and the package is back at an affected version. A person's decision
(false positive, risk acceptance, a reopen of the lifecycle's closure) is never undone here, and the uid is never a
second row, so a closed finding is never opened again by creation.

**Notification** (`notify`): an incident. One e-mail and one chat message per project, with all of that project's new
(or reopened) malicious-package findings of the run, to the project's contacts and the security admins, through the
direct pipeline (`email_service.send_malicious_package_alert`, `chat_notification_service.malicious_package_message`),
not the lifecycle outbox. A per-finding, per-day claim (`job_claim_service.claim_date`, `mal_notice:<id>`) makes each
opening notified once, whichever path opened it.

**Paths**: the nightly step `malicious_package_sweep` (intel chain, right after the advisory fetch), the post-import
check of an environment whose report kept an inventory (`trigger_import_check`), and the RETRO kind
`malicious_packages` (preview, apply, undo). All open findings only while `MALICIOUS_PACKAGE_FINDINGS_ENABLED` is on
(off by default); the lifecycle of the findings already open runs whatever the switch says.
"""
import hashlib
import logging
from datetime import date, datetime, timezone

# The matching helpers MAL-01 shares with SBOM-01 live in one place; these names stay importable from here.
from services.inventory_match_common import (  # noqa: F401
    MAL_PREFIX, MATCH_ECOSYSTEMS, matched_rows, range_text, record_affects, row_key, start_import_check,
    version_affected,
)
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

KIND = 'malicious_package'
#: A finding a RETRO undo took back: the row and its uid stay, closed, so no path opens it again.
KIND_WITHDRAWN = 'malicious_package_withdrawn'
KINDS = (KIND, KIND_WITHDRAWN)
TAG = 'malicious-package'
#: The stream's scan tool and test title. Not a product name; never import-enabled.
TOOL_NAME = 'Malicious package check'
TEST_TITLE = 'Malicious packages'
UID_PREFIX = 'malicious:'
SETTING_KEY = 'MALICIOUS_PACKAGE_FINDINGS_ENABLED'
SYSTEM_ACTOR_NAME = 'Malicious package check'
SYSTEM_ACTOR_EMAIL = 'malicious-package@secops.local'
#: The nightly step's `job_run` and claim name (services/intel_chain_service.py, services/schedule.py).
SWEEP_JOB_NAME = 'malicious_package_sweep'
#: The most findings one run closes because their record was withdrawn. Over it, none is closed and the run says so:
#: a mass disappearance of records is a feed problem until a person has looked. A code constant.
WITHDRAWN_CLOSE_MAX = 25
#: `pg_advisory_xact_lock(namespace, environment id)`: one creator per environment at a time.
_LOCK_NAMESPACE = 14_000_243
_SEVERITY = 'Critical'
_CHUNK = 1000

LIFECYCLE_KEEP = 'keep'
LIFECYCLE_GONE = 'package_gone'
LIFECYCLE_WITHDRAWN = 'record_withdrawn'

# Why a component gets no new finding (RETRO preview). Stable codes.
REASON_EXISTS = 'already_open'
REASON_NOT_MATCHED = 'not_matched'


def reason_label(code):
    from flask_babel import gettext
    labels = {
        REASON_EXISTS: gettext('a finding for this package, version and record exists already (open or closed)'),
        REASON_NOT_MATCHED: gettext('no longer matches a malicious-package record'),
        'gone': gettext('the package left the scan since the preview'),
    }
    return labels.get(code, code)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def enabled(settings=None) -> bool:
    """The switch every creating path obeys (Settings → Advisory, admin only, off by default)."""
    from services.setting_registry import default_of
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    return parse_bool(settings.get(SETTING_KEY), default_of(SETTING_KEY), key=SETTING_KEY)


def is_malicious_package_finding(finding) -> bool:
    """Whether a finding (an object or a dict) is one this check opened, withdrawn or not."""
    kind = finding.get('derived_kind') if isinstance(finding, dict) else getattr(finding, 'derived_kind', None)
    return kind in KINDS


# -- matching -------------------------------------------------------------------------------------------------------

def make_uid(advisory_id, ecosystem, package_key, version):
    """`malicious:<MAL id>|<ecosystem>|<package key>|<version>`, unique within the environment's stream."""
    return f'{UID_PREFIX}{advisory_id}|{ecosystem}|{package_key}|{(version or "").strip()}'[:500]


def parse_uid(uid):
    """(MAL id, ecosystem, package key, version) of a uid, or None."""
    if not (uid or '').startswith(UID_PREFIX):
        return None
    parts = uid[len(UID_PREFIX):].split('|', 3)
    return tuple(parts) if len(parts) == 4 else None


def _hash(uid):
    return hashlib.sha256(uid.encode()).hexdigest()


def _safe_urls(urls):
    """The http(s) addresses of `urls`, in order, without repeats."""
    out = []
    for url in urls:
        url = (url or '').strip()
        if url.lower().startswith(('https://', 'http://')) and url not in out and not any(c.isspace() for c in url):
            out.append(url[:500])
    return out


def _matched_rows(session, test_ids):
    """(component row, advisory row) pairs of the malicious-package records that name a package in `test_ids`' lists:
    same ecosystem, same package key, a `MAL-` id from OSV (the shared join, `inventory_match_common.matched_rows`).
    Versions are judged afterwards (`record_affects`)."""
    from models.native import NativeAdvisoryIntel
    return matched_rows(session, test_ids, [NativeAdvisoryIntel.advisory_id.like(f'{MAL_PREFIX}%'),
                                            NativeAdvisoryIntel.source == 'osv'])


def evaluate(session, *, environment_ids=None):
    """The findings the current inventories call for: {(environment id, uid): target}. Read only.

    A target names its environment and project, the package (ecosystem, key, name as listed, version), the record (id,
    summary, reference addresses, ranges), the component row ids that list it (the RETRO items) and `existing_id` /
    `existing_kind` when a finding with its uid exists already (open, closed or withdrawn)."""
    from models.native import NativeEnvironment, NativeTest
    from services.scan_component_service import current_list_tests
    lists = current_list_tests(session, environment_ids)
    test_env = {test_id: env for env, tests in lists.items() for test_id in tests}
    if not test_env:
        return {}
    grouped = {}
    for row in _matched_rows(session, test_env):
        env = test_env.get(row.test_id)
        key = (env, row.ecosystem, row.package, row.version, row.advisory_id)
        entry = grouped.setdefault(key, {'rows': [], 'component_ids': set(), 'names': set(), 'summary': None,
                                         'urls': []})
        entry['rows'].append({'vulnerable_version_range': row.vulnerable_version_range,
                              'first_patched_version': row.first_patched_version,
                              'affected_versions': row.affected_versions})
        entry['component_ids'].add(row.id)
        entry['names'].add(row.name)
        entry['summary'] = entry['summary'] or row.summary
        if row.advisory_url:
            entry['urls'].append(row.advisory_url)
    if not grouped:
        return {}
    projects = dict(session.query(NativeEnvironment.id, NativeEnvironment.product_id)
                    .filter(NativeEnvironment.id.in_(sorted({k[0] for k in grouped}))))
    targets = {}
    for (env, eco, key, version, advisory_id), entry in sorted(grouped.items(), key=lambda item: repr(item[0])):
        # Dedupe the rows (one per release line or listed version, possibly once per test of the environment).
        rows = list({row_key(r['vulnerable_version_range'], r['first_patched_version'], r['affected_versions']): r
                     for r in entry['rows']}.values())
        if record_affects(eco, version, rows) is not True:
            continue
        uid = make_uid(advisory_id, eco, key, version)
        targets[(env, uid)] = {
            'environment_id': env, 'project_id': projects.get(env), 'ecosystem': eco, 'package_key': key,
            'name': sorted(entry['names'])[0] if entry['names'] else key, 'version': version,
            'advisory_id': advisory_id, 'summary': entry['summary'],
            'urls': _safe_urls(entry['urls'] + [f'https://osv.dev/vulnerability/{advisory_id}']),
            'ranges': sorted({range_text(r) for r in rows}),
            'component_ids': sorted(entry['component_ids']), 'uid': uid, 'hash': _hash(uid),
            'existing_id': None, 'existing_kind': None,
        }
    existing = _existing(session, targets)
    for target_key, (finding_id, kind) in existing.items():
        if target_key in targets:
            targets[target_key]['existing_id'] = finding_id
            targets[target_key]['existing_kind'] = kind
    return targets


def _existing(session, targets):
    """{(environment id, uid): (finding id, derived_kind)} of the findings this check made for `targets`' uids."""
    from models.native import NativeFinding, NativeTest
    uids = sorted({uid for _env, uid in targets})
    found = {}
    for start in range(0, len(uids), _CHUNK):
        rows = (session.query(NativeFinding.id, NativeFinding.unique_id_from_tool, NativeTest.environment_id,
                              NativeFinding.derived_kind)
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .filter(NativeFinding.derived_kind.in_(KINDS),
                        NativeFinding.unique_id_from_tool.in_(uids[start:start + _CHUNK]))
                .order_by(NativeFinding.id))
        for finding_id, uid, environment_id, kind in rows:
            found.setdefault((environment_id, uid), (finding_id, kind))
    return found


# -- the finding ----------------------------------------------------------------------------------------------------

def _description(target):
    """Fixed sentences the application writes, the record's summary and its http(s) references."""
    summary = (target.get('summary') or '').strip()
    lines = [
        f"Malicious package. The OpenSSF malicious-packages record {target['advisory_id']} (via OSV) lists "
        f"{target['name']} {target['version']} ({target['ecosystem']}) as malicious, and a scan of this environment "
        f"lists that package at that version. A malicious package is an incident, not a vulnerability to schedule: "
        f"code someone published to harm its users ran, or will run, wherever it is installed.",
    ]
    if summary:
        lines.append(f"Record summary: {summary[:1000]}")
    lines.append(f"Versions the record covers: {', '.join(target.get('ranges') or []) or 'all versions'}.")
    if target.get('urls'):
        lines.append('References:\n' + '\n'.join(f'- {url}' for url in target['urls']))
    return '\n\n'.join(lines)


def _mitigation(target):
    return (f"1. Remove {target['name']} {target['version']} from the project: take it out of the manifest and the "
            f"lockfile, and rebuild every image and artifact that included it.\n"
            f"2. Treat every secret the build or the running service could read as exposed: rotate credentials, "
            f"tokens and keys of the CI runners, the build machines and the runtime environment.\n"
            f"3. Check the lockfile history and the version control history for when the package came in and who or "
            f"what brought it in (a direct dependency, a transitive one, a typo), and look for its activity in the "
            f"logs of that period.")


def build_finding(session, target, project, *, test_id=None):
    """The finding `target` would be, not added to the session. Severity Critical, risk level urgent, its SLA from the
    Critical policy of its project, counted from today."""
    from models.native import NativeFinding
    from services.dedup_service import DedupService
    from services.priority_service import recompute_finding_priority
    from services.sla_service import SLAService
    finding = NativeFinding(
        test_id=test_id,
        title=f"Malicious package: {target['name']} {target['version']} ({target['advisory_id']})"[:511],
        severity=_SEVERITY,
        description=_description(target),
        mitigation=_mitigation(target),
        refs='\n'.join(target.get('urls') or []) or None,
        active=True, verified=False, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
        is_manual=False, under_review=False,
        date=date.today(),
        component_name=target['name'][:200], component_version=target['version'],
        cve=None, advisory_id=target['advisory_id'],
        unique_id_from_tool=target['uid'], hash_code=target['hash'],
        hash_algorithm=DedupService.HASH_ALGORITHM_VERSION,
        tags=['sca', 'derived', TAG, f"ecosystem:{target['ecosystem']}"],
        derived_kind=KIND,
        kev_listed=False,
    )
    finding.sla_start_date = SLAService.today()
    if project is not None:
        days = SLAService.get_sla_days(finding.severity, project.id, session=session)
        if days is not None:
            finding.sla_expiration_date = SLAService.deadline_from_days(finding, days)
        recompute_finding_priority(finding, project, session=session)
    # Whatever the score says: a malicious package is urgent (priority_service keeps it so on every recompute).
    finding.risk_level = 'urgent'
    return finding


def _actor():
    from utils.audit import system_actor
    return system_actor(SYSTEM_ACTOR_NAME, email=SYSTEM_ACTOR_EMAIL)


def stream_test(session, environment_id):
    """The environment's malicious-package stream: its own scan tool and test title, so no scanner import matches it."""
    from sqlalchemy.exc import IntegrityError
    from models.native import NativeScanTool, NativeTest
    tool = session.query(NativeScanTool).filter_by(name=TOOL_NAME).first()
    if tool is None:
        try:
            with session.begin_nested():
                tool = NativeScanTool(name=TOOL_NAME, static_tool=False, dynamic_tool=False, import_enabled=False)
                session.add(tool)
        except IntegrityError:
            tool = session.query(NativeScanTool).filter_by(name=TOOL_NAME).one()
    test = (session.query(NativeTest)
            .filter_by(environment_id=environment_id, scan_tool_id=tool.id, title=TEST_TITLE)
            .order_by(NativeTest.id).first())
    if test is None:
        test = NativeTest(environment_id=environment_id, scan_tool_id=tool.id, title=TEST_TITLE,
                          scan_date=date.today(), tags=[TAG])
        session.add(test)
        session.flush()
    return test


def _lock_environment(session, environment_id):
    from sqlalchemy import text
    session.execute(text('SELECT pg_advisory_xact_lock(:namespace, :environment)'),
                    {'namespace': _LOCK_NAMESPACE, 'environment': int(environment_id)})


def _in_test(session, test_id, uid):
    from models.native import NativeFinding
    return (session.query(NativeFinding)
            .filter(NativeFinding.test_id == test_id, NativeFinding.unique_id_from_tool == uid,
                    NativeFinding.derived_kind.isnot(None))
            .order_by(NativeFinding.id).first())


def open_target(session, target, *, actor=None, retro_run_id=None, detail_suffix=''):
    """Open the finding `target` stands for, or return the one already there (open, closed or withdrawn: the same uid
    is never a second row, so a person's decision on it stands). Every creating path comes here.

    Returns (finding, created, staged audit entry or None). Nothing is committed. Under the environment's advisory lock
    the existing row is looked up first; the partial unique index `uq_n_finding_derived_uid` (migration 199) is the
    guard for a writer that did not take the lock."""
    from sqlalchemy.exc import IntegrityError
    from models.native import NativeProject
    from services.finding_state_service import record_lifecycle_event
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import log_action
    actor = actor or _actor()
    _lock_environment(session, target['environment_id'])
    test = stream_test(session, target['environment_id'])
    found = _in_test(session, test.id, target['uid'])
    if found is not None:
        return found, False, None
    project = session.get(NativeProject, target['project_id']) if target.get('project_id') else None
    finding = build_finding(session, target, project, test_id=test.id)
    try:
        with session.begin_nested():
            session.add(finding)
            session.flush()
    except IntegrityError as exc:
        if not _is_unique_violation(exc):
            raise
        found = _in_test(session, test.id, target['uid'])
        if found is None:
            raise
        return found, False, None
    payload = {'uid': target['uid'], 'component_ids': list(target.get('component_ids') or [])[:50]}
    if retro_run_id is not None:
        payload['retro_run_id'] = retro_run_id
    record_lifecycle_event(
        session, finding.id, 'malicious_package_created', new_state='active', actor_name=SYSTEM_ACTOR_NAME,
        actor_email=SYSTEM_ACTOR_EMAIL,
        reason=f"{target['name']} {target['version']} is listed by malicious-package record {target['advisory_id']}",
        payload=payload, destinations=[])
    entry = log_action(
        'malicious_package_finding_created', target_type='finding', target_id=finding.id,
        detail=(f"Malicious package finding #{finding.id} opened on {target['name']} {target['version']} "
                f"({target['ecosystem']}) for {target['advisory_id']} ({target['uid']}).{detail_suffix}"),
        session=session, commit=False, actor=actor)
    return finding, True, entry


def create_findings(session, *, settings=None, environment_ids=None):
    """Open the findings the evaluation calls for. Nothing at all while the switch is off. One commit; each finding with
    its lifecycle event and its audit row under the system actor. Returns {'enabled', 'created', 'existing',
    'finding_ids'}."""
    from utils.audit import forward_audit
    result = {'enabled': enabled(settings), 'created': 0, 'existing': 0, 'finding_ids': []}
    if not result['enabled']:
        return result
    targets = evaluate(session, environment_ids=environment_ids)
    staged = []
    for _key, target in sorted(targets.items(), key=lambda item: (item[0][0], item[0][1])):
        if target['existing_id'] or not target.get('project_id'):
            result['existing'] += 1
            continue
        finding, created, entry = open_target(session, target)
        if not created:
            result['existing'] += 1
            continue
        staged.append(entry)
        result['created'] += 1
        result['finding_ids'].append(finding.id)
    session.commit()
    for entry in staged:
        forward_audit(entry)
    return result


# -- the lifecycle --------------------------------------------------------------------------------------------------

def _record_rows(session, advisory_id, cache):
    """The advisory rows of one record, read once per run."""
    from models.native import NativeAdvisoryIntel
    if advisory_id not in cache:
        cache[advisory_id] = [
            {'ecosystem': eco, 'package_name': name, 'vulnerable_version_range': rng, 'first_patched_version': fixed,
             'affected_versions': listed}
            for eco, name, rng, fixed, listed in session.query(
                NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name,
                NativeAdvisoryIntel.vulnerable_version_range, NativeAdvisoryIntel.first_patched_version,
                NativeAdvisoryIntel.affected_versions)
            .filter(NativeAdvisoryIntel.advisory_id == advisory_id, feed_rows())]
    return cache[advisory_id]


def _ecosystem_has_records(session, ecosystem, cache):
    """Whether the ecosystem still holds malicious-package rows: an ecosystem whose data is gone (taken off the sync
    list, a failed load) withdraws nothing."""
    from models.native import NativeAdvisoryIntel
    key = ('eco', ecosystem)
    if key not in cache:
        cache[key] = session.query(NativeAdvisoryIntel.id).filter(
            NativeAdvisoryIntel.ecosystem == ecosystem, NativeAdvisoryIntel.advisory_id.like(f'{MAL_PREFIX}%'),
            NativeAdvisoryIntel.source == 'osv').first() is not None
    return cache[key]


def _advisory_fresh(session, cache):
    if 'fresh' not in cache:
        from services.cpe_check_service import advisory_ingest_stale
        stale, _last = advisory_ingest_stale(session)
        cache['fresh'] = not stale
    return cache['fresh']


def lifecycle_decision(session, finding, *, cache=None):
    """What today's evidence says about one finding this check opened: (decision, detail).

    - `record_withdrawn`: the record has no row any more, the advisory sync is fresh and the ecosystem still holds
      malicious-package rows;
    - `package_gone`: the environment holds component lists and none lists the package at this version;
    - `keep`: anything else, with `affected` saying whether the package is there at a version the record covers.
      Unknown is not permission: no list, an unreadable uid or a comparator that cannot tell keep the row as it is.
    """
    from services.scan_component_service import current_list_tests, versions_present
    cache = {} if cache is None else cache
    parsed = parse_uid(finding.unique_id_from_tool)
    if parsed is None:
        return LIFECYCLE_KEEP, {'why': 'unreadable uid'}
    advisory_id, ecosystem, package_key, version = parsed
    from services.scan_component_service import component_key
    record = _record_rows(session, advisory_id, cache)
    if not record:
        if _advisory_fresh(session, cache) and _ecosystem_has_records(session, ecosystem, cache):
            return LIFECYCLE_WITHDRAWN, {}
        return LIFECYCLE_KEEP, {'why': 'record missing, not shown withdrawn'}
    rows = [row for row in record
            if row['ecosystem'] == ecosystem and component_key(ecosystem, row['package_name']) == package_key]
    environment_id = finding.test.environment_id
    lists_key = ('lists', environment_id)
    if lists_key not in cache:
        cache[lists_key] = current_list_tests(session, [environment_id]).get(environment_id, [])
    present = versions_present(session, environment_id, ecosystem, package_key, cache[lists_key])
    if present is None:
        return LIFECYCLE_KEEP, {'why': 'no component list'}
    if version not in present:
        return LIFECYCLE_GONE, {'versions': sorted(present)}
    return LIFECYCLE_KEEP, {'affected': bool(rows) and record_affects(ecosystem, version, rows) is True}


def _close_reason(finding, decision, detail):
    parsed = parse_uid(finding.unique_id_from_tool)
    advisory_id, _eco, key, version = parsed
    package = finding.component_name or key
    if decision == LIFECYCLE_WITHDRAWN:
        return (f"OSV withdrew the malicious-package record {advisory_id}: it no longer stands behind it. Closed as out "
                f"of scope by the malicious package check.")
    now_at = ', '.join(detail.get('versions') or [])
    return (f"The scans of this environment no longer list {package} {version}"
            + (f"; they list {package} {now_at}." if now_at else '; the package left them.')
            + ' Closed as mitigated by the malicious package check. Rotating the secrets the package could read is '
              'still needed if it ever ran.')


def _person_reopened(session, finding_id):
    from models.native import NativeFindingLifecycleEvent
    return session.query(NativeFindingLifecycleEvent.id).filter(
        NativeFindingLifecycleEvent.finding_id == finding_id, NativeFindingLifecycleEvent.event_type == 'reopened',
        (NativeFindingLifecycleEvent.actor_email.is_(None))
        | (NativeFindingLifecycleEvent.actor_email != SYSTEM_ACTOR_EMAIL)).first() is not None


def closed_by_lifecycle(session, finding):
    """Whether the finding's latest state change is this check closing it as mitigated (so it may reopen it). A
    person's decision (false positive, risk acceptance, out of scope, duplicate) is never reopened here."""
    from models.native import NativeFindingLifecycleEvent
    if finding.mitigated is None or finding.false_p or finding.risk_accepted or finding.out_of_scope \
            or finding.duplicate:
        return False
    last = (session.query(NativeFindingLifecycleEvent)
            .filter(NativeFindingLifecycleEvent.finding_id == finding.id,
                    NativeFindingLifecycleEvent.event_type != 'malicious_package_created')
            .order_by(NativeFindingLifecycleEvent.created_at.desc(), NativeFindingLifecycleEvent.id.desc()).first())
    return last is not None and last.event_type == 'mitigated' and last.actor_email == SYSTEM_ACTOR_EMAIL


def lifecycle_pass(session, *, environment_ids=None):
    """Close and reopen this check's findings on today's evidence (`lifecycle_decision`), whatever the switch says.

    Through `finding_state_service.transition_finding_status` as the system actor, each change with its lifecycle
    event, note and audit row, committed alone. Withdrawn closures are applied only when they are at most
    `WITHDRAWN_CLOSE_MAX`. Returns counts and `reopened_ids` (to notify)."""
    from models.native import NativeFinding, NativeTest
    from services.finding_state_service import transition_finding_status
    from services.findings_service import FindingsService
    from utils.async_sync import trigger_finding_sync
    stats = {'checked': 0, 'mitigated': 0, 'withdrawn': 0, 'withdrawn_held': 0, 'reopened': 0, 'kept': 0,
             'held_by_person': 0, 'failed': 0, 'reopened_ids': []}
    query = session.query(NativeFinding.id).filter(NativeFinding.derived_kind == KIND)
    if environment_ids is not None:
        query = (query.join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .filter(NativeTest.environment_id.in_(sorted(set(environment_ids)))))
    ids = [fid for (fid,) in query.order_by(NativeFinding.id)]
    if not ids:
        return stats
    open_ids = {fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.id.in_(ids), FindingsService._robust_active_filter())}
    cache, plan = {}, []
    for finding_id in ids:
        finding = session.get(NativeFinding, finding_id)
        if finding is None or finding.derived_kind != KIND:
            continue
        stats['checked'] += 1
        decision, detail = lifecycle_decision(session, finding, cache=cache)
        if finding_id in open_ids:
            if decision == LIFECYCLE_KEEP:
                stats['kept'] += 1
            elif _person_reopened(session, finding_id):
                stats['held_by_person'] += 1
            else:
                plan.append((finding_id, 'close', decision, detail))
        elif decision == LIFECYCLE_KEEP and detail.get('affected') and closed_by_lifecycle(session, finding):
            plan.append((finding_id, 'reopen', decision, detail))
    withdrawn = [item for item in plan if item[2] == LIFECYCLE_WITHDRAWN]
    if len(withdrawn) > WITHDRAWN_CLOSE_MAX:
        logger.warning('Malicious package check: %d findings would close because their record was withdrawn, above '
                       'the bound of %d; none is closed, a person should look at the advisory data first.',
                       len(withdrawn), WITHDRAWN_CLOSE_MAX)
        stats['withdrawn_held'] = len(withdrawn)
        plan = [item for item in plan if item[2] != LIFECYCLE_WITHDRAWN]
    for finding_id, action, decision, detail in plan:
        finding = session.get(NativeFinding, finding_id)
        try:
            if action == 'close':
                withdrawn_close = decision == LIFECYCLE_WITHDRAWN
                ok, error = transition_finding_status(
                    session, finding_id, 'out_of_scope' if withdrawn_close else 'active', withdrawn_close,
                    actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
                    reason=_close_reason(finding, decision, detail), expected_active=True, commit=False)
                if not ok:
                    raise RuntimeError('transition refused')
                stats['withdrawn' if withdrawn_close else 'mitigated'] += 1
            else:
                parsed = parse_uid(finding.unique_id_from_tool)
                reason = (f"{finding.component_name or parsed[2]} {parsed[3]} is listed by a scan of this environment "
                          f"again, at a version malicious-package record {parsed[0]} covers: reopened by the malicious "
                          f"package check.")
                ok, error = transition_finding_status(
                    session, finding_id, 'active', True, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
                    actor_name=SYSTEM_ACTOR_NAME, reason=reason, expected_active=False, commit=False)
                if not ok:
                    raise RuntimeError('transition refused')
                finding.risk_level = 'urgent'
                stats['reopened'] += 1
                stats['reopened_ids'].append(finding_id)
            session.commit()
        except Exception as exc:
            logger.error('Malicious package check: lifecycle of finding #%s failed (%s)', finding_id,
                         type(exc).__name__)
            session.rollback()
            stats['failed'] += 1
            continue
        trigger_finding_sync(finding_id)
    return stats


# -- withdrawing (the RETRO undo) ----------------------------------------------------------------------------------

def withdraw(session, finding, *, actor, actor_email, actor_name, reason):
    """Take one finding back, uncommitted: an open one closes as out of scope (its note is `reason`), a closed one gets
    the note alone; `derived_kind` becomes `malicious_package_withdrawn`, so no path opens its uid again and its
    lifecycle stops. Returns the staged audit entries."""
    from models.native import NativeFinding, NativeNote
    from services.finding_state_service import transition_finding_status
    from services.findings_service import FindingsService
    from utils.audit import log_action
    is_open = session.query(NativeFinding.id).filter(
        NativeFinding.id == finding.id, FindingsService._robust_active_filter()).first() is not None
    if is_open:
        ok, error = transition_finding_status(
            session, finding.id, 'out_of_scope', True, actor=actor, actor_email=actor_email, actor_name=actor_name,
            reason=reason, commit=False)
        if not ok:
            raise RuntimeError(f'malicious package finding #{finding.id}: transition refused')
    else:
        session.add(NativeNote(entry=f'Malicious package finding withdrawn: {reason}', date=_now(), private=False,
                               finding_id=finding.id))
    finding.derived_kind = KIND_WITHDRAWN
    return [log_action('malicious_package_finding_withdrawn', target_type='finding', target_id=finding.id,
                       detail=f'Malicious package finding #{finding.id} ({finding.unique_id_from_tool}) withdrawn. '
                              f'{reason}',
                       session=session, commit=False, actor=actor)]


def _created_events(session, *, run_id=None, since=None):
    """(finding id, payload) of the `malicious_package_created` events, of one RETRO run or since a time."""
    import json
    from models.native import NativeFindingLifecycleEvent
    query = session.query(NativeFindingLifecycleEvent.finding_id, NativeFindingLifecycleEvent.payload_json).filter(
        NativeFindingLifecycleEvent.event_type == 'malicious_package_created')
    if run_id is not None:
        query = query.filter(NativeFindingLifecycleEvent.payload_json.like(f'%"retro_run_id": {int(run_id)}%'))
    if since is not None:
        query = query.filter(NativeFindingLifecycleEvent.created_at >= since)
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
    return (session.query(NativeFinding).filter(NativeFinding.id.in_(sorted(ids)), NativeFinding.derived_kind.in_(KINDS))
            .order_by(NativeFinding.id).all())


def findings_opened_today_for(session, component_ids):
    """Ids of the open findings created today whose creation names one of `component_ids` (a RETRO batch's)."""
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    wanted = set(component_ids or [])
    if not wanted:
        return []
    since = datetime.combine(date.today(), datetime.min.time())
    ids = {fid for fid, payload in _created_events(session, since=since)
           if wanted & set(payload.get('component_ids') or [])}
    if not ids:
        return []
    return [fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.id.in_(sorted(ids)), NativeFinding.derived_kind == KIND, FindingsService._robust_active_filter())]


# -- notification ---------------------------------------------------------------------------------------------------

def _security_admins(session):
    """The security admins' e-mail recipients (active accounts with an address)."""
    from models.dashboard import User
    from services.access_service import is_deactivated
    out = []
    for user in session.query(User).filter(User.role == 'sec_admin', User.email.isnot(None)).order_by(User.id):
        if user.email and not is_deactivated(user):
            out.append({'name': user.name or user.email.split('@')[0], 'email': user.email, 'role': 'Security admin'})
    return out


def recipients_for(session, project_id, dojo_service=None):
    """The project's contacts (`analytics._get_product_contacts`: owner fields and developer+ grantees who did not turn
    project e-mails off; no kind covers this alert) and the security admins, one entry per address (case ignored)."""
    from services.analytics import _get_product_contacts
    seen, out = set(), []
    for person in list(_get_product_contacts(dojo_service, project_id)) + _security_admins(session):
        email = (person.get('email') or '').strip()
        if email and email.lower() not in seen:
            seen.add(email.lower())
            out.append(person)
    return out


def notify(session, finding_ids, *, dojo_service=None, today=None):
    """One e-mail and one chat message per project for the malicious-package findings `finding_ids` just opened or
    reopened. Each finding is claimed first (`mal_notice:<id>` for today); one another path already claimed is left
    out. Never raises; returns {'projects': n, 'findings': n, 'failed': n}."""
    from models.native import NativeEnvironment, NativeFinding, NativeNotificationConfig, NativeProject, NativeTest
    from services.job_claim_service import claim_date, utc_today
    result = {'projects': 0, 'findings': 0, 'failed': 0}
    ids = sorted(set(finding_ids or []))
    if not ids:
        return result
    today = today or utc_today()
    try:
        rows = (session.query(NativeFinding.id, NativeFinding.title, NativeFinding.component_name,
                              NativeFinding.component_version, NativeFinding.advisory_id, NativeFinding.tags,
                              NativeEnvironment.name, NativeProject.id, NativeProject.name)
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                .filter(NativeFinding.id.in_(ids), NativeFinding.derived_kind == KIND)
                .order_by(NativeProject.id, NativeFinding.id).all())
    except Exception as exc:
        logger.error('Malicious package check: findings to notify could not be read (%s)', type(exc).__name__)
        session.rollback()
        result['failed'] = len(ids)
        return result
    by_project = {}
    for fid, title, name, version, advisory_id, tags, env_name, project_id, project_name in rows:
        if not claim_date(session, f'mal_notice:{fid}', today):
            continue
        ecosystem = next((t.split(':', 1)[1] for t in (tags or []) if isinstance(t, str) and t.startswith('ecosystem:')),
                         '')
        by_project.setdefault((project_id, project_name), []).append({
            'id': fid, 'title': title, 'package': name, 'version': version, 'advisory_id': advisory_id,
            'ecosystem': ecosystem, 'environment': env_name})
    for (project_id, project_name), findings in by_project.items():
        result['projects'] += 1
        result['findings'] += len(findings)
        try:
            from services.email_service import send_malicious_package_alert
            recipients = recipients_for(session, project_id, dojo_service=dojo_service)
            if not send_malicious_package_alert(recipients, project_name, project_id, findings):
                logger.warning('Malicious package check: the e-mail for project #%s was not sent', project_id)
        except Exception as exc:
            logger.error('Malicious package check: the e-mail for project #%s failed (%s)', project_id,
                         type(exc).__name__)
            result['failed'] += 1
        try:
            from services.chat_notification_service import (malicious_package_message, page_link, send_slack_notification,
                                                             send_teams_notification)
            cfg = session.query(NativeNotificationConfig).filter_by(product_id=project_id).first()
            if cfg and cfg.channels_enabled:
                title, message = malicious_package_message(project_name, findings)
                link = page_link('project', project_id)
                if cfg.slack_webhook_url:
                    send_slack_notification(cfg.slack_webhook_url, title, message, severity=_SEVERITY, link=link)
                if cfg.teams_webhook_url:
                    send_teams_notification(cfg.teams_webhook_url, title, message, severity=_SEVERITY, link=link)
        except Exception as exc:
            logger.error('Malicious package check: the chat message for project #%s failed (%s)', project_id,
                         type(exc).__name__)
            result['failed'] += 1
    return result


# -- the nightly step and the import trigger ------------------------------------------------------------------------

def pass_needed(session, settings=None):
    """Whether there is anything to do: the switch is on, or a finding this check opened is not withdrawn (its
    lifecycle runs whatever the switch says). Read before the claim, so an idle night records no run."""
    from models.native import NativeFinding
    if enabled(settings):
        return True
    return session.query(NativeFinding.id).filter(NativeFinding.derived_kind == KIND).first() is not None


def run_pass(session, *, settings=None, environment_ids=None, dojo_service=None):
    """The lifecycle, then creation (nothing while off), then one notification per project for what opened."""
    lifecycle = lifecycle_pass(session, environment_ids=environment_ids)
    created = create_findings(session, settings=settings, environment_ids=environment_ids)
    notified = notify(session, created['finding_ids'] + lifecycle['reopened_ids'], dojo_service=dojo_service)
    return {'lifecycle': lifecycle, 'created': created, 'notified': notified}


def run_sweep(app=None):
    """The intel chain's step right after the advisory fetch: a daily claim across every worker, then
    `job_run('malicious_package_sweep')` around all of the work."""
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run

    def _execute():
        settings = app.config.get('SETTINGS_SERVICE') if app is not None else None
        dojo = app.config.get('DOJO_SERVICE') if app is not None else None
        if not pass_needed(db.session, settings):
            return None
        if not claim_date(db.session, SWEEP_JOB_NAME, utc_today()):
            logger.info("Malicious package check: another worker already claimed today's run, skipping.")
            return None
        with job_run(SWEEP_JOB_NAME) as outcome:
            result = run_pass(db.session, settings=settings, dojo_service=dojo)
            lifecycle, created = result['lifecycle'], result['created']
            logger.info('Malicious package check: lifecycle %s, created %s, notified %s',
                        {k: v for k, v in lifecycle.items() if k != 'reopened_ids'},
                        {k: v for k, v in created.items() if k != 'finding_ids'}, result['notified'])
            outcome.report(succeeded=created['created'] + lifecycle['mitigated'] + lifecycle['withdrawn']
                           + lifecycle['reopened'],
                           failed=lifecycle['failed'] + result['notified']['failed'],
                           processed=lifecycle['checked'] + created['created'])
            if lifecycle['withdrawn_held']:
                outcome.note(f"{lifecycle['withdrawn_held']} withdrawn-record closures held back (over "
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
        app, environment_id, label='Malicious package check', thread_name='malicious-package-check',
        gate=lambda: pass_needed(db.session, app.config.get('SETTINGS_SERVICE')),
        run=lambda env: run_pass(db.session, settings=app.config.get('SETTINGS_SERVICE'), environment_ids=[env],
                                 dojo_service=app.config.get('DOJO_SERVICE')))


# -- the switch -----------------------------------------------------------------------------------------------------

def switch_confirmation(new_value):
    """The Advisory tab's confirmation text for MALICIOUS_PACKAGE_FINDINGS_ENABLED (setting_registry `confirm_text`).
    On: the dry run now (read only). Off: how many stay open, with their lifecycle."""
    from flask_babel import gettext
    from models import db
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    from services.settings_service import parse_bool
    if parse_bool(new_value, False):
        targets = evaluate(db.session)
        new = [t for t in targets.values() if not t['existing_id']]
        projects = len({t['project_id'] for t in new})
        return gettext('Dry run now: %(num)s Critical findings would be opened in %(projects)s projects, and each '
                       "project's contacts and the security admins would get an e-mail and a chat message at once. "
                       'Preview them on the Retroactive actions page first.', num=len(new), projects=projects)
    count = (db.session.query(NativeFinding.id)
             .filter(NativeFinding.derived_kind == KIND, FindingsService._robust_active_filter()).count())
    return gettext('No new malicious package findings will be opened. The %(num)s open ones stay, and still close when '
                   'the package leaves the scans.', num=count)
