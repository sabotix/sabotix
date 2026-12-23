"""INV-03 part 1: internal advisories, the security team's own record of a vulnerability no feed carries yet.

Plan: internal plan INV-03. An internal advisory (`models.native.NativeInternalAdvisory`) has a
title, an optional description, an optional CVE (owner decision K5: a zero day often has none), an optional severity and
CVSS, reference addresses and one or more affected package ranges (`NativeInternalAdvisoryAffected`). Its id is
`INT-<id>`; no feed id starts with `INT-`.

**Lifecycle.** `create_draft` -> `update` (any number of times) -> `publish` -> `update` -> `withdraw`. A draft affects
nothing. Publishing copies its ranges into `n_advisory_intel` (`rows_for_intel`, `source='internal'`, one row per
range, the feed's shape, `published_at` the publication time), where Inventory Watch matches them like feed rows
(`inventory_match_service`: an advisory without a CVE keys its targets by `INT-<id>`). Editing a published advisory
rewrites those rows in the same transaction; withdrawing deletes them and keeps the reason. This module is the only
writer of `source='internal'` rows; the feed ingest deletes rows by the feed's own advisory ids and never meets an
`INT-` id.

**Decisions** (owner, 2026-10-23, the plan's recommendations): K1 no four-eyes rule, one staff member publishes, the
preview, the audit row and the immediate withdrawal are the safeguards; K3 severity: the CVE's merged CVSS first, then
this advisory's (`inventory_match_service.severity_for`); K5 an advisory without a CVE is allowed.

**Effects on findings.** After an edit or a withdrawal of a published advisory, Inventory Watch's `lifecycle_pass` runs
at once for the environments that hold its findings: a narrowed range closes as `record_narrowed`, a withdrawn advisory
as `record_withdrawn` (out of scope; a finding a person reopened is left alone). Opening findings (part 2, K2 a):
publishing, and an edit that widens a range, open them at once while
INVENTORY_MATCH_FINDINGS_ENABLED is on (`open_findings_now`); the nightly sweep and the post-import check open the
rest under the same switch. The preview is `internal_advisory_view_service.preview`.

**Linking a CVE** (part 3, the plan's section 3): `relink_cve` gives a published advisory that has none its CVE. Its
`n_advisory_intel` rows take the CVE, so Inventory Watch keys their targets by it from then on and they join the feed
rows of that CVE (one target, the union of the ranges). Each finding keyed by `INT-<id>` is re-keyed in the same
transaction (`cve`, uid and hash from `derived_uid(CVE, ...)`, title), so the next sweep sees the CVE target as
`already_derived` and opens no second finding. Where the environment already holds a derived finding with the CVE's uid
(the feed came first), an open internal finding closes as its duplicate (`duplicate_of_id`, K11's pattern) and a closed
one is left as it is: its `INT-` key no longer has rows (`inventory_match_service._advisory_rows`), so nothing reopens
it. The K12 counter and K11 verification then read the CVE. A CVE once linked is not changed here.

**Access and audit.** Every write is staff only (`utils.roles.STAFF_ROLES`); the routes check it first, the service
again. Publishing, editing a published advisory and withdrawing commit together with their audit row
(`commit_audited_transaction`, `human_actor`); saving a draft is audited best effort. A refusal a person reads is an
`AdminInputError` with a translatable message.

Text is stored as typed (no HTML is ever rendered from it: the pages escape it); reference addresses are http(s) only
and pass through `|safe_href` on the page.
"""
import json
import logging
import re
from datetime import datetime, timezone

from services.inventory_match_common import matchable_ecosystem
from services.inventory_match_service import INTERNAL_PREFIX, INTERNAL_SOURCE
from utils.errors import AdminInputError, N_

logger = logging.getLogger(__name__)

STATUS_DRAFT = 'draft'
STATUS_PUBLISHED = 'published'
STATUS_WITHDRAWN = 'withdrawn'
STATUSES = (STATUS_DRAFT, STATUS_PUBLISHED, STATUS_WITHDRAWN)

SEVERITIES = ('Critical', 'High', 'Medium', 'Low')
CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')

TITLE_MAX = 200
DESCRIPTION_MAX = 20000
CVSS_VECTOR_MAX = 120
REFERENCES_MAX = 20
REFERENCE_MAX = 500
AFFECTED_MAX = 200
#: `n_advisory_intel.package_name` holds 255 characters; the internal table's 300 leave room for the typed name.
PACKAGE_MAX = 255
RANGE_MAX = 255
FIXED_MAX = 100
REASON_MAX = 2000
SUMMARY_MAX = 500

AUDIT_TARGET = 'internal_advisory'
ACTION_DRAFT = 'internal_advisory_draft_saved'
ACTION_PUBLISH = 'internal_advisory_publish'
ACTION_UPDATE = 'internal_advisory_update'
ACTION_WITHDRAW = 'internal_advisory_withdraw'
ACTION_CVE_LINK = 'internal_advisory_cve_link'
#: The lifecycle event each Inventory Watch finding of the advisory gets when a CVE is linked (part 3).
EVENT_CVE_LINKED = 'internal_advisory_cve_linked'
DECISION_CVE_LINKED = 'internal_advisory:cve_linked'

_RANGE_CLAUSE = re.compile(r'^\s*(>=|<=|==|=|>|<)?\s*(\S+)\s*$')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _require_staff(user):
    """Defence in depth: the routes refuse first. Not a message for a person."""
    from utils.roles import STAFF_ROLES, role_of
    if user is None or role_of(user) not in STAFF_ROLES:
        raise PermissionError('internal advisories are written by staff (admin, sec_admin) only')


# -- validation ---------------------------------------------------------------------------------------------------------

def _text(value):
    return value.strip() if isinstance(value, str) else ('' if value is None else str(value).strip())


def _clean_fields(*, title, description, cve, severity, cvss_score, cvss_vector, references):
    """The advisory's own fields, checked and normalised, or an AdminInputError naming the first problem."""
    title = ' '.join(_text(title).split())
    if not title:
        raise AdminInputError(N_('Enter a title.'))
    if len(title) > TITLE_MAX:
        raise AdminInputError(N_('The title is longer than %(max)s characters.'), max=TITLE_MAX)
    description = _text(description) or None
    if description and len(description) > DESCRIPTION_MAX:
        raise AdminInputError(N_('The description is longer than %(max)s characters.'), max=DESCRIPTION_MAX)
    cve = _text(cve).upper() or None
    if cve and not CVE_RE.match(cve):
        raise AdminInputError(N_('Enter the CVE as CVE-YYYY-NNNN, or leave it empty.'))
    severity = _text(severity)
    if severity:
        severity = next((s for s in SEVERITIES if s.lower() == severity.lower()), None)
        if severity is None:
            raise AdminInputError(N_('Choose a severity: Critical, High, Medium or Low.'))
    severity = severity or None
    score = _text(cvss_score)
    if score:
        try:
            score = round(float(score), 1)
        except ValueError:
            score = None
        if score is None or not 0.0 <= score <= 10.0:
            raise AdminInputError(N_('Enter a CVSS score between 0.0 and 10.0.'))
    score = score if score != '' else None
    vector = _text(cvss_vector) or None
    if vector and (len(vector) > CVSS_VECTOR_MAX or any(c.isspace() for c in vector)):
        raise AdminInputError(N_('Enter the CVSS vector without spaces, at most %(max)s characters.'),
                              max=CVSS_VECTOR_MAX)
    return {'title': title, 'description': description, 'cve': cve, 'severity': severity, 'cvss_score': score,
            'cvss_vector': vector, 'references': clean_references(references)}


def clean_references(references):
    """The reference addresses (a list, or text with one per line), each http(s) with no spaces, without repeats."""
    if isinstance(references, str):
        references = references.splitlines()
    out = []
    for number, url in enumerate(references or (), start=1):
        url = _text(url)
        if not url:
            continue
        if (not url.lower().startswith(('https://', 'http://')) or any(c.isspace() for c in url)
                or len(url) > REFERENCE_MAX):
            raise AdminInputError(N_('Reference %(row)s is not an http(s) address of at most %(max)s characters.'),
                                  row=number, max=REFERENCE_MAX)
        if url not in out:
            out.append(url)
    if len(out) > REFERENCES_MAX:
        raise AdminInputError(N_('Enter at most %(max)s references.'), max=REFERENCES_MAX)
    return out


def _readable(ecosystem, vulnerable_range, fixed):
    """Whether Inventory Watch's comparator can judge a version against this range (MAL-01 rule: a version it cannot
    read is no match, so a range it cannot read would silently match nothing). Tried with the range's own bounds and
    the fixed version as sample versions: each must give True or False, never None."""
    from services.inventory_match_common import version_affected
    samples = []
    if vulnerable_range:
        for clause in vulnerable_range.split(','):
            match = _RANGE_CLAUSE.match(clause)
            if not match:
                return False
            samples.append(match.group(2))
    if fixed:
        samples.append(fixed)
    return all(version_affected(ecosystem, sample, vulnerable_range, fixed) is not None for sample in samples)


def _exact_only(vulnerable_range, fixed):
    """Whether a row names one exact version (`== 1.2.4-r1`) or none at all: what an apk distribution's row may say
    (INV-06 K3: apk-tools ordering is not implemented, so no range and no fixed version can be judged)."""
    if fixed:
        return False
    if not vulnerable_range:
        return True
    match = _RANGE_CLAUSE.match(vulnerable_range)
    return bool(match) and ',' not in vulnerable_range and match.group(1) == '=='


def validate_affected(rows):
    """The affected package ranges, checked and normalised: [{'ecosystem', 'package_name' (the comparison key,
    `scan_component_service.component_key`), 'name_as_typed', 'vulnerable_version_range', 'first_patched_version'}].

    Each row is a mapping with `ecosystem`, `package` (or `package_name` / `name_as_typed`), `vulnerable_version_range`
    and `first_patched_version`. The ecosystem must be one Inventory Watch matches (`matchable_ecosystem`, canonical
    spelling: a language registry, an OS distribution key such as `amazon:2023` or the family alone, or `jdk`); the
    range uses the syntax the matcher reads (`>=1.0.0, <1.4.2`, `== 1.3.0`, `<2.0`) and is tried with a sample version
    (`_readable`); a row with neither range nor fixed version is every version (SBOM-01 K4). Raises AdminInputError
    naming the row.

    INV-06 part 3: OS package versions are judged in their package manager's order (rpm, dpkg) and JDK versions in
    JEP 223's (`os_version_order`); a `jdk` row names its vendor (`runtime_components.JDK_VENDORS`); an apk
    distribution (Alpine, Wolfi, ...) has no order here, so its rows name exact versions (`== 1.2.4-r1`) or none."""
    from services.advisory_ecosystems import JDK, canonical_ecosystem, package_manager_of
    from services.runtime_components import JDK_VENDORS
    from services.scan_component_service import component_key
    rows = list(rows or ())
    if len(rows) > AFFECTED_MAX:
        raise AdminInputError(N_('Enter at most %(max)s affected packages.'), max=AFFECTED_MAX)
    out, seen = [], set()
    for number, row in enumerate(rows, start=1):
        typed_eco = _text(row.get('ecosystem'))
        eco = canonical_ecosystem(typed_eco)
        if not matchable_ecosystem(eco):
            raise AdminInputError(N_('Row %(row)s: Inventory Watch does not match packages of the ecosystem '
                                     '"%(ecosystem)s".'), row=number, ecosystem=typed_eco[:50])
        name = _text(row.get('package') or row.get('name_as_typed') or row.get('package_name'))
        key = component_key(eco, name)
        if not key:
            raise AdminInputError(N_('Row %(row)s: enter a package name.'), row=number)
        if eco == JDK and key not in JDK_VENDORS:
            raise AdminInputError(N_('Row %(row)s: a JDK row names its vendor as the package: %(vendors)s.'),
                                  row=number, vendors=', '.join(JDK_VENDORS))
        if len(key) > PACKAGE_MAX or len(name) > PACKAGE_MAX:
            raise AdminInputError(N_('Row %(row)s: the package name is longer than %(max)s characters.'),
                                  row=number, max=PACKAGE_MAX)
        vulnerable_range = _text(row.get('vulnerable_version_range')) or None
        fixed = _text(row.get('first_patched_version')) or None
        if (vulnerable_range and len(vulnerable_range) > RANGE_MAX) or (fixed and len(fixed) > FIXED_MAX):
            raise AdminInputError(N_('Row %(row)s: the version range is longer than %(range_max)s characters or the '
                                     'fixed version longer than %(fixed_max)s.'),
                                  row=number, range_max=RANGE_MAX, fixed_max=FIXED_MAX)
        if package_manager_of(eco) == 'apk' and not _exact_only(vulnerable_range, fixed):
            raise AdminInputError(N_('Row %(row)s: versions of %(ecosystem)s are matched exactly; write the range as '
                                     '== 1.2.4-r1 and leave the fixed version empty.'),
                                  row=number, ecosystem=eco)
        if not _readable(eco, vulnerable_range, fixed):
            raise AdminInputError(N_('Row %(row)s: the version range "%(range)s" with the fixed version "%(fixed)s" '
                                     'cannot be read; write it as >=1.0.0, <1.4.2.'),
                                  row=number, range=vulnerable_range or '', fixed=fixed or '')
        identity = (eco, key, vulnerable_range)
        if identity in seen:
            raise AdminInputError(N_('Row %(row)s repeats an earlier row.'), row=number)
        seen.add(identity)
        out.append({'ecosystem': eco, 'package_name': key, 'name_as_typed': name,
                    'vulnerable_version_range': vulnerable_range, 'first_patched_version': fixed})
    return out


def _affected_dicts(advisory):
    return [{'ecosystem': row.ecosystem, 'package': row.name_as_typed or row.package_name,
             'vulnerable_version_range': row.vulnerable_version_range,
             'first_patched_version': row.first_patched_version} for row in advisory.affected]


def references_of(advisory):
    try:
        value = json.loads(advisory.references_json or '[]')
    except ValueError:
        return []
    return [url for url in value if isinstance(url, str)] if isinstance(value, list) else []


# -- the matching view --------------------------------------------------------------------------------------------------

def rows_for_intel(advisory):
    """The `n_advisory_intel` rows a published advisory stands for: one per affected range, the feed's shape,
    `source='internal'`, `advisory_id` `INT-<id>`, the CVE when it has one, the title as the summary, the first
    reference as the address, `published_at` its publication time (Inventory Watch's first-known time)."""
    references = references_of(advisory)
    return [{'advisory_id': advisory.advisory_id, 'cve': advisory.cve or None, 'ecosystem': row.ecosystem,
             'package_name': row.package_name, 'vulnerable_version_range': row.vulnerable_version_range,
             'first_patched_version': row.first_patched_version, 'summary': (advisory.title or '')[:SUMMARY_MAX],
             'advisory_url': references[0] if references else None, 'source': INTERNAL_SOURCE,
             'published_at': advisory.published_at}
            for row in advisory.affected]


def _intel_query(session, advisory):
    from models.native import NativeAdvisoryIntel
    return session.query(NativeAdvisoryIntel).filter(NativeAdvisoryIntel.advisory_id == advisory.advisory_id,
                                                     NativeAdvisoryIntel.source == INTERNAL_SOURCE)


def _write_intel_rows(session, advisory):
    """Replace the advisory's `n_advisory_intel` rows with `rows_for_intel` in the caller's transaction. Uncommitted."""
    from models.native import NativeAdvisoryIntel
    _intel_query(session, advisory).delete(synchronize_session=False)
    session.add_all(NativeAdvisoryIntel(**row) for row in rows_for_intel(advisory))
    session.flush()


def _affected_environments(session, advisory):
    """The environments that hold an Inventory Watch finding keyed by this advisory's id or its CVE."""
    from sqlalchemy import or_
    from models.native import NativeFinding, NativeTest
    from services.derived_finding_service import UID_PREFIX
    from services.inventory_match_service import KIND
    keys = [k for k in (advisory.advisory_id, advisory.cve) if k]
    if not keys:
        return []
    return sorted({env for (env,) in session.query(NativeTest.environment_id)
                   .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
                   .filter(NativeFinding.derived_kind == KIND,
                           or_(*[NativeFinding.unique_id_from_tool.like(f'{UID_PREFIX}{k.upper()}|%') for k in keys]))
                   .distinct()})


def _run_lifecycle(session, environment_ids):
    """Inventory Watch's lifecycle for `environment_ids`, after the decision committed. A failure here is logged and
    left to the nightly sweep, which runs the same pass: the advisory's change already stands."""
    if not environment_ids:
        return None
    from services.inventory_match_service import lifecycle_pass
    try:
        return lifecycle_pass(session, environment_ids=environment_ids)
    except Exception as exc:
        session.rollback()
        logger.error('Internal advisory: the Inventory Watch lifecycle for %d environment(s) failed (%s); the nightly '
                     'sweep runs it again.', len(environment_ids), type(exc).__name__)
        return None


def open_findings_now(session, advisory, *, settings=None):
    """K2 a (INV-03 part 2): open the Inventory Watch findings of this advisory's rows at once, after its decision
    committed, only while `INVENTORY_MATCH_FINDINGS_ENABLED` is on (`create_findings` reads the switch and does nothing
    while it is off; the nightly sweep and the post-import check then keep to the switch too). Only this advisory's
    targets (`advisory_ids`), trigger `internal_advisory`, each finding with its lifecycle event and its audit row under
    Inventory Watch's system actor, one transaction per environment. Returns `create_findings`'s result, or None when
    it failed: the failure is logged and left to the nightly sweep, the publication already stands."""
    from services import inventory_match_service as inv
    try:
        return inv.create_findings(session, settings=settings, trigger=inv.TRIGGER_INTERNAL_ADVISORY,
                                   advisory_ids=[advisory.advisory_id])
    except Exception as exc:
        session.rollback()
        logger.error('Internal advisory %s: opening its Inventory Watch findings failed (%s); the nightly sweep opens '
                     'them.', advisory.advisory_id, type(exc).__name__)
        return None


# -- writing ------------------------------------------------------------------------------------------------------------

def _locked(session, internal_id):
    from models.native import NativeInternalAdvisory
    advisory = (session.query(NativeInternalAdvisory).filter(NativeInternalAdvisory.id == internal_id)
                .with_for_update().one_or_none())
    if advisory is None:
        session.rollback()
        raise AdminInputError(N_('The internal advisory was not found.'))
    return advisory


def _apply_fields(advisory, fields):
    advisory.title = fields['title']
    advisory.description = fields['description']
    advisory.cve = fields['cve']
    advisory.severity = fields['severity']
    advisory.cvss_score = fields['cvss_score']
    advisory.cvss_vector = fields['cvss_vector']
    advisory.references_json = json.dumps(fields['references'])


def _replace_affected(session, advisory, rows):
    """The advisory's ranges become `rows`. The old ones are deleted and flushed first, so a row kept as it was does
    not meet its own unique key."""
    from models.native import NativeInternalAdvisoryAffected
    advisory.affected = []
    session.flush()
    advisory.affected = [NativeInternalAdvisoryAffected(**row) for row in rows]
    session.flush()


def _summary(advisory):
    return (f"{advisory.advisory_id} '{(advisory.title or '')[:100]}': {len(advisory.affected)} affected package "
            f"range(s), CVE {advisory.cve or 'none'}, severity {advisory.severity or 'unrated'}")


def _audit_best_effort(action, advisory, detail, user):
    from utils.audit import human_actor, log_action
    log_action(action, target_type=AUDIT_TARGET, target_id=advisory.id, detail=detail, actor=human_actor(user))


def create_draft(session, user, *, title, description=None, cve=None, severity=None, cvss_score=None,
                 cvss_vector=None, references=(), affected=()):
    """A new draft, committed, with its `INT-<id>` written in the same transaction. A draft affects nothing; its rows
    are checked now (`validate_affected`) and again at publication. Audited best effort."""
    from models.native import NativeInternalAdvisory, NativeInternalAdvisoryAffected
    _require_staff(user)
    fields = _clean_fields(title=title, description=description, cve=cve, severity=severity, cvss_score=cvss_score,
                           cvss_vector=cvss_vector, references=references)
    rows = validate_affected(affected)
    advisory = NativeInternalAdvisory(status=STATUS_DRAFT, created_by_id=getattr(user, 'id', None),
                                      created_at=_now(), updated_at=_now())
    _apply_fields(advisory, fields)
    advisory.affected = [NativeInternalAdvisoryAffected(**row) for row in rows]
    try:
        session.add(advisory)
        session.flush()
        advisory.advisory_id = f'{INTERNAL_PREFIX}{advisory.id}'
        session.commit()
    except Exception:
        session.rollback()
        raise
    _audit_best_effort(ACTION_DRAFT, advisory, f'Internal advisory draft created: {_summary(advisory)}.', user)
    return advisory


def update(session, internal_id, user, *, title, description=None, cve=None, severity=None, cvss_score=None,
           cvss_vector=None, references=(), affected=(), settings=None):
    """Replace the advisory's fields and ranges (a form's whole content).

    A draft: committed, audited best effort. A published advisory: its `n_advisory_intel` rows are rewritten in the same
    transaction, which commits with its audit row (`internal_advisory_update`); then Inventory Watch's lifecycle runs
    for the environments holding its findings (a narrowed range closes them as `record_narrowed`). Its CVE cannot be
    changed here (`relink_cve` links one to an advisory published without). A withdrawn advisory is not changed. Part 2: a widened range opens its new
    findings at once while Inventory Watch's switch is on (`open_findings_now`), as publishing does."""
    from utils.audit import commit_audited_transaction, human_actor
    _require_staff(user)
    fields = _clean_fields(title=title, description=description, cve=cve, severity=severity, cvss_score=cvss_score,
                           cvss_vector=cvss_vector, references=references)
    rows = validate_affected(affected)
    advisory = _locked(session, internal_id)
    try:
        if advisory.status == STATUS_WITHDRAWN:
            raise AdminInputError(N_('A withdrawn advisory cannot be changed.'))
        published = advisory.status == STATUS_PUBLISHED
        if published and (fields['cve'] or None) != (advisory.cve or None):
            raise AdminInputError(N_('The CVE of a published advisory cannot be changed.'))
        if published and not rows:
            raise AdminInputError(N_('Add at least one affected package.'))
        _apply_fields(advisory, fields)
        advisory.updated_at = _now()
        _replace_affected(session, advisory, rows)
        if published:
            _write_intel_rows(session, advisory)
        else:
            session.commit()
    except Exception:
        session.rollback()
        raise
    if not published:
        _audit_best_effort(ACTION_DRAFT, advisory, f'Internal advisory draft saved: {_summary(advisory)}.', user)
        return advisory
    commit_audited_transaction(ACTION_UPDATE, AUDIT_TARGET, advisory.id,
                               detail=f'Published internal advisory changed: {_summary(advisory)}.',
                               session=session, actor=human_actor(user))
    _run_lifecycle(session, _affected_environments(session, advisory))
    advisory.opened_now = open_findings_now(session, advisory, settings=settings)
    return advisory


def publish(session, internal_id, user, *, settings=None):
    """Publish a draft: its ranges are checked again, copied into `n_advisory_intel` (`rows_for_intel`) and the status,
    the person and the time written, all in one transaction with the audit row (`internal_advisory_publish`). K1: one
    staff member publishes. K2 a (part 2): after the commit, the findings open at once while Inventory Watch's switch
    is on (`open_findings_now`; its result is left on `advisory.opened_now`); while it is off only the rows stand."""
    from utils.audit import commit_audited_transaction, human_actor
    _require_staff(user)
    advisory = _locked(session, internal_id)
    try:
        if advisory.status != STATUS_DRAFT:
            raise AdminInputError(N_('Only a draft can be published.'))
        if not advisory.affected:
            raise AdminInputError(N_('Add at least one affected package.'))
        validate_affected(_affected_dicts(advisory))
        now = _now()
        advisory.status = STATUS_PUBLISHED
        advisory.published_by_id = getattr(user, 'id', None)
        advisory.published_at = now
        advisory.updated_at = now
        _write_intel_rows(session, advisory)
    except Exception:
        session.rollback()
        raise
    commit_audited_transaction(ACTION_PUBLISH, AUDIT_TARGET, advisory.id,
                               detail=f'Internal advisory published: {_summary(advisory)}.',
                               session=session, actor=human_actor(user))
    advisory.opened_now = open_findings_now(session, advisory, settings=settings)
    return advisory


def withdraw(session, internal_id, user, *, reason):
    """Withdraw a published advisory: its `n_advisory_intel` rows are deleted and the status, the person, the time and
    the reason (required) written, in one transaction with the audit row (`internal_advisory_withdraw`). Then Inventory
    Watch's lifecycle runs for the environments holding its findings: they close as `record_withdrawn` (out of scope);
    a finding a person reopened is left alone."""
    from utils.audit import commit_audited_transaction, human_actor
    _require_staff(user)
    reason = _text(reason)
    if not reason:
        raise AdminInputError(N_('Give a reason for withdrawing the advisory.'))
    if len(reason) > REASON_MAX:
        raise AdminInputError(N_('The reason is longer than %(max)s characters.'), max=REASON_MAX)
    advisory = _locked(session, internal_id)
    try:
        if advisory.status != STATUS_PUBLISHED:
            raise AdminInputError(N_('Only a published advisory can be withdrawn.'))
        environments = _affected_environments(session, advisory)
        _intel_query(session, advisory).delete(synchronize_session=False)
        now = _now()
        advisory.status = STATUS_WITHDRAWN
        advisory.withdrawn_by_id = getattr(user, 'id', None)
        advisory.withdrawn_at = now
        advisory.withdraw_reason = reason
        advisory.updated_at = now
        session.flush()
    except Exception:
        session.rollback()
        raise
    commit_audited_transaction(ACTION_WITHDRAW, AUDIT_TARGET, advisory.id,
                               detail=f'Internal advisory withdrawn: {_summary(advisory)}. Reason: {reason[:500]}',
                               session=session, actor=human_actor(user))
    _run_lifecycle(session, environments)
    return advisory


# -- linking a CVE (part 3) ---------------------------------------------------------------------------------------------

def _int_keyed_findings(session, advisory):
    """The derived findings keyed by this advisory's `INT-<id>`: Inventory Watch's, open or closed, and those a RETRO
    undo withdrew (`inventory_match_withdrawn`: their uid must move too, or the CVE target would open again)."""
    from models.native import NativeFinding
    from services.derived_finding_service import UID_PREFIX
    from services.inventory_match_service import KIND, KIND_WITHDRAWN
    return (session.query(NativeFinding)
            .filter(NativeFinding.derived_kind.in_((KIND, KIND_WITHDRAWN)),
                    NativeFinding.unique_id_from_tool.like(f'{UID_PREFIX}{advisory.advisory_id.upper()}|%'))
            .order_by(NativeFinding.id).all())


def _holder_of(session, environment_id, uid, finding_id):
    """The other derived finding of the environment that holds `uid` (any derived kind: ADV-14 shares it), or None."""
    from models.native import NativeFinding, NativeTest
    return (session.query(NativeFinding).join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .filter(NativeTest.environment_id == environment_id, NativeFinding.unique_id_from_tool == uid,
                    NativeFinding.derived_kind.isnot(None), NativeFinding.id != finding_id)
            .order_by(NativeFinding.id).first())


def _is_open(finding):
    """`FindingsService._robust_active_filter` for one loaded finding."""
    return bool(finding.active and finding.mitigated is None and not finding.false_p and not finding.duplicate
                and not finding.out_of_scope and not finding.risk_accepted)


def _rekey(session, finding, cve, new_uid):
    """The finding becomes the CVE's: `cve`, uid, hash, title, and KEV/EPSS and priority from the CVE's intel row.
    Severity and SLA stay as they are (a person may already work to them). Uncommitted."""
    from models.native import NativeVulnIntel
    from services.derived_finding_service import derived_hash
    old_key = (finding.advisory_id or '').upper()
    finding.unique_id_from_tool = new_uid
    finding.hash_code = derived_hash(new_uid)
    finding.cve = cve
    if old_key and (finding.title or '').upper().startswith(f'{old_key}:'):
        finding.title = f'{cve}{finding.title[len(old_key):]}'[:511]
    intel = session.get(NativeVulnIntel, cve)
    if intel is not None:
        finding.epss_score = intel.epss_score
        finding.kev_listed = bool(intel.kev_listed)
        environment = finding.test.environment if finding.test is not None else None
        project = environment.product if environment is not None else None
        if project is not None:
            from services.priority_service import recompute_finding_priority
            recompute_finding_priority(finding, project, session=session)


def _merge_into(session, finding, holder, cve, user):
    """The environment already holds the CVE's finding (the feed came first): an open internal finding closes as its
    duplicate (K11's pattern, `duplicate_of_id`); a closed one stays as it is. Returns whether it was closed now."""
    from services.finding_state_service import transition_finding_status
    from services.inventory_match_service import _dismiss_review
    from utils.audit import human_actor
    if not _is_open(finding):
        finding.cve = cve
        return False
    ok, error = transition_finding_status(
        session, finding.id, 'duplicate', True, actor=human_actor(user), actor_email=getattr(user, 'email', None),
        actor_name=getattr(user, 'name', None),
        reason=(f'{cve} was linked to internal advisory {finding.advisory_id}; this environment already holds '
                f'finding #{holder.id} for {cve} on the same package and version. That finding is the record; this '
                f'one closes as its duplicate. Its history stays here.'),
        decision_ref=DECISION_CVE_LINKED, commit=False)
    if not ok:
        raise RuntimeError(error)
    finding.cve = cve
    finding.duplicate_of_id = holder.id
    finding.duplicate_detected_at = _now()
    _dismiss_review(session, finding.id, 'Its internal advisory now names a CVE another finding already carries.')
    return True


def _relink_findings(session, advisory, cve, user):
    """Re-key or merge every finding keyed by the advisory's `INT-<id>` (see the module docstring), under each
    environment's derived stream lock (Inventory Watch's creators take the same one). Uncommitted. Returns
    {'rekeyed': [...], 'merged': [...], 'left': [...]} of finding ids and the 'environments' concerned."""
    from services import derived_finding_service as derived
    from services.finding_state_service import record_lifecycle_event
    findings = _int_keyed_findings(session, advisory)
    environments = sorted({f.test.environment_id for f in findings})
    for environment_id in environments:
        derived._lock_environment(session, environment_id)
    outcome = {'rekeyed': [], 'merged': [], 'left': [], 'environments': environments}
    actor_email, actor_name = getattr(user, 'email', None), getattr(user, 'name', None)
    for finding in findings:
        parsed = derived.parse_uid(finding.unique_id_from_tool)
        if parsed is None:
            continue
        old_uid = finding.unique_id_from_tool
        # The same uid `evaluate` builds for the CVE target: only the key segment changes.
        new_uid = derived.UID_PREFIX + '|'.join((cve,) + tuple(parsed[1:]))
        holder = _holder_of(session, finding.test.environment_id, new_uid, finding.id)
        payload = {'advisory_id': advisory.advisory_id, 'cve': cve, 'old_uid': old_uid}
        if holder is None:
            _rekey(session, finding, cve, new_uid)
            outcome['rekeyed'].append(finding.id)
            payload['new_uid'] = new_uid
            reason = (f'{cve} was linked to internal advisory {advisory.advisory_id}: this finding is now the '
                      f'Inventory Watch finding of {cve}.')
        else:
            merged = _merge_into(session, finding, holder, cve, user)
            outcome['merged' if merged else 'left'].append(finding.id)
            payload['holder_finding_id'] = holder.id
            reason = (f'{cve} was linked to internal advisory {advisory.advisory_id}; finding #{holder.id} already '
                      f'carries {cve} here' + (', so this one closed as its duplicate.' if merged
                                               else '; this closed finding stays as it was.'))
        record_lifecycle_event(session, finding.id, EVENT_CVE_LINKED, actor_name=actor_name, actor_email=actor_email,
                               reason=reason, payload=payload, destinations=[])
    session.flush()
    return outcome


def relink_cve(session, internal_id, user, *, cve):
    """Link a CVE to a published advisory that has none (part 3; K5: a zero day often starts without one).

    In one transaction with its audit row (`internal_advisory_cve_link`): the advisory and its `n_advisory_intel` rows
    take the CVE, and each finding keyed by `INT-<id>` is re-keyed to the CVE or, where the environment already holds
    the CVE's derived finding, merged into it (`_relink_findings`). No second finding is opened: from now on the
    sweep's target for these rows is the CVE's, `already_derived`. After the commit Inventory Watch's lifecycle runs
    for the environments concerned (a scanner that already reports the CVE verifies the finding at once, K11). A
    draft takes its CVE in the form; a CVE once linked, or published with the advisory, is not changed. The outcome is
    left on `advisory.relinked`."""
    from utils.audit import commit_audited_transaction, human_actor
    from utils.async_sync import trigger_finding_sync
    _require_staff(user)
    cve = _text(cve).upper()
    if not CVE_RE.match(cve):
        raise AdminInputError(N_('Enter the CVE as CVE-YYYY-NNNN.'))
    advisory = _locked(session, internal_id)
    try:
        if advisory.status != STATUS_PUBLISHED:
            raise AdminInputError(N_('A CVE is linked to a published advisory; a draft takes it in the form.'))
        if advisory.cve:
            raise AdminInputError(N_('This advisory already names a CVE; it cannot be changed.'))
        advisory.cve = cve
        advisory.updated_at = _now()
        _write_intel_rows(session, advisory)
        outcome = _relink_findings(session, advisory, cve, user)
    except Exception:
        session.rollback()
        raise
    commit_audited_transaction(
        ACTION_CVE_LINK, AUDIT_TARGET, advisory.id,
        detail=(f'CVE {cve} linked to internal advisory {_summary(advisory)}. Inventory Watch findings: '
                f"{len(outcome['rekeyed'])} re-keyed to {cve}, {len(outcome['merged'])} closed as duplicates of the "
                f"finding already held for {cve}, {len(outcome['left'])} closed and left as they were."),
        session=session, actor=human_actor(user))
    for finding_id in outcome['merged']:
        trigger_finding_sync(finding_id)
    _run_lifecycle(session, _affected_environments(session, advisory))
    advisory.relinked = outcome
    return advisory
