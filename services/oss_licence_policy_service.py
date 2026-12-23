"""LIC-01 part 1: the organisation's open-source licence policy (allow / review / deny per licence).

Plan: internal plan LIC-01. NOT the product licence (PROD-05, `licence_*.py`, `licence_gate.py`):
everything here is `oss_licence_`.

- The policy is one row per licence (`NativeOssLicencePolicy`, table `n_oss_licence_policy`): the licence id as the
  person writes it (an SPDX id or the name Trivy writes), a verdict (`allow`, `review`, `deny`) and a note. Matching is
  by the whole name, case-insensitive (K5): `GPL-3.0` and `GPL-3.0-only` are two rows. A licence that has no row is
  "not in the list", which is not a decision (`verdict_for` returns None). An empty table is no policy.
- The verdict is a view (K2): nothing here touches a finding's status, severity or SLA.
- `licence_name_of(finding)` is the licence a finding states: `n_finding.license_name` (the Trivy parser writes it from
  migration 249 on), else read from the title the Trivy parser builds (`<name> license in <package>` or
  `<name> license`), so a row imported before the column existed reads the same (K3). The caller decides whether the
  finding is a licence finding (`scan_class_from_tags`); this module does not.
- `set_entry` and `delete_entry` are the only writers. Each checks the role again (the routes refuse first), and
  commits the change and its audit row as one transaction (`commit_audited_transaction`).

Part 2 (the views, read only): `project_licences` (one project's licence packages, every verdict, deny first),
`denied_packages` (the installation-wide list of packages under a deny or review licence, and the CSV's rows) and
`verdict_state` / `verdicts_for_findings` (the badge on a finding). One policy read per request: the pages load
`policy_map` once and pass it down. An empty policy says nothing: no verdict, no badge.
"""
import re

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from utils.errors import AdminInputError, N_

VERDICT_ALLOW = 'allow'
VERDICT_REVIEW = 'review'
VERDICT_DENY = 'deny'
#: In the order a page sorts them after the "not in the list" rows are placed (deny first, allow last).
VERDICTS = (VERDICT_ALLOW, VERDICT_REVIEW, VERDICT_DENY)

LICENCE_ID_MAX = 100
NOTE_MAX = 500

ACTION_SET = 'oss_licence_policy_set'
ACTION_DELETE = 'oss_licence_policy_delete'
TARGET_TYPE = 'oss_licence_policy'

#: What a licence id may hold: letters, digits, `.`, `+`, `-` and spaces (SPDX ids, and names such as
#: "BSD 3-Clause License" or "GPL-3.0+").
_LICENCE_ID = re.compile(r'^[A-Za-z0-9.+\- ]+$')

#: The titles `services/parsers/trivy.py` `_parse_license` builds. The first `" license in "` ends the name: the package
#: comes after it, and a licence name does not hold that text.
_TITLE_WITH_PACKAGE = re.compile(r'^(.+?) license in ', re.DOTALL)
_TITLE_WITHOUT_PACKAGE = re.compile(r'^(.+) license$', re.DOTALL)


def _require_staff(user):
    """Defence in depth: the routes refuse first. Not a message for a person."""
    from utils.roles import STAFF_ROLES, role_of
    if user is None or role_of(user) not in STAFF_ROLES:
        raise PermissionError('the oss licence policy is written by staff (admin, sec_admin) only')


# -- reads --------------------------------------------------------------------------------------------------------------

def key_of(licence_id):
    """The matching key of a licence name: trimmed, case-folded, whole (K5)."""
    return (licence_id or '').strip().lower()


def list_entries(session):
    """Every policy row, by licence id (case-insensitive), one query."""
    from models.native import NativeOssLicencePolicy
    return session.query(NativeOssLicencePolicy).order_by(
        func.lower(NativeOssLicencePolicy.licence_id), NativeOssLicencePolicy.id).all()


def policy_map(session):
    """`{lower(licence_id): row}`, one query. Empty when there is no policy."""
    return {key_of(row.licence_id): row for row in list_entries(session)}


def verdict_for(name, policy):
    """`allow`, `review` or `deny` for a licence name, or None when the policy has no row for it (not a decision).

    `policy` is `policy_map(session)`, or any mapping of lower-cased id to a row with a `verdict`. An empty or missing
    name has none.
    """
    key = key_of(name)
    if not key or not policy:
        return None
    row = policy.get(key)
    return getattr(row, 'verdict', None) if row is not None else None


def licence_name_from_title(title):
    """The licence name inside a Trivy licence finding's title, or '' when the title has none of its shapes."""
    text = (title or '').strip()
    match = _TITLE_WITH_PACKAGE.match(text) or _TITLE_WITHOUT_PACKAGE.match(text)
    return match.group(1).strip() if match else ''


def licence_name_of(finding):
    """The licence a finding states: its `license_name` column, else the name read from its title (K3)."""
    named = (getattr(finding, 'license_name', None) or '').strip()
    return named or licence_name_from_title(getattr(finding, 'title', None))


# -- validation ---------------------------------------------------------------------------------------------------------

def clean_licence_id(raw):
    text = ' '.join((raw or '').split())
    if not text:
        raise AdminInputError(N_('Enter a licence id, for example GPL-3.0-only or MIT.'))
    if len(text) > LICENCE_ID_MAX:
        raise AdminInputError(N_('The licence id is longer than %(max)s characters.'), max=LICENCE_ID_MAX)
    if not _LICENCE_ID.match(text):
        raise AdminInputError(N_('A licence id may hold letters, digits, spaces and the characters . + - only.'))
    return text


def clean_verdict(raw):
    value = (raw or '').strip().lower()
    if value not in VERDICTS:
        raise AdminInputError(N_('Choose a verdict: Allow, Review or Deny.'))
    return value


def clean_note(raw):
    text = (raw or '').strip()
    if len(text) > NOTE_MAX:
        raise AdminInputError(N_('The note is longer than %(max)s characters.'), max=NOTE_MAX)
    return text or None


def _is_duplicate_key(exc):
    """True for a unique violation (SQLSTATE 23505); any other IntegrityError is not a lost race."""
    return getattr(getattr(exc, 'orig', None), 'pgcode', None) == '23505'


def _author(user):
    return (getattr(user, 'name', None) or getattr(user, 'email', None) or str(getattr(user, 'id', '')))[:255] or None


def _summary(row):
    return f"{row.licence_id} -> {row.verdict}" + (f" ({row.note})" if row.note else '')


def _find_by_key(session, key, *, exclude_id=None):
    from models.native import NativeOssLicencePolicy
    query = session.query(NativeOssLicencePolicy).filter(func.lower(NativeOssLicencePolicy.licence_id) == key)
    if exclude_id is not None:
        query = query.filter(NativeOssLicencePolicy.id != exclude_id)
    return query.first()


# -- writes -------------------------------------------------------------------------------------------------------------

def set_entry(session, user, *, licence_id, verdict, note=None, entry_id=None):
    """Add a policy row, or change the row `entry_id` names; returns the row, committed with its audit row.

    A licence that is already in the list (any letter case) is refused when adding: the person edits that row. A change
    may rename the licence id, to one no other row has. Raises `AdminInputError` for anything written for the person
    (`PermissionError` for a caller that is not staff, `LookupError` for an unknown `entry_id`).
    """
    from models.native import NativeOssLicencePolicy
    from utils.audit import commit_audited_transaction, human_actor
    _require_staff(user)
    licence_id = clean_licence_id(licence_id)
    verdict = clean_verdict(verdict)
    note = clean_note(note)
    row = None
    before = None
    if entry_id is not None:
        row = session.get(NativeOssLicencePolicy, entry_id)
        if row is None:
            raise LookupError('no such oss licence policy row')
        before = _summary(row)
    if _find_by_key(session, key_of(licence_id), exclude_id=entry_id) is not None:
        raise AdminInputError(N_('%(id)s is already in the list. Change that row instead.'), id=licence_id)
    try:
        if row is None:
            row = NativeOssLicencePolicy(licence_id=licence_id, verdict=verdict, note=note,
                                         created_by=_author(user))
            session.add(row)
        else:
            row.licence_id, row.verdict, row.note = licence_id, verdict, note
            row.created_by = _author(user)
        session.flush()
        if before is None:
            detail = f'Licence policy row added: {_summary(row)}.'
        else:
            detail = f'Licence policy row changed: {before} -> {_summary(row)}.'
        commit_audited_transaction(ACTION_SET, target_type=TARGET_TYPE, target_id=str(row.id), detail=detail,
                                   session=session, actor=human_actor(user))
    except IntegrityError as exc:
        session.rollback()
        if _is_duplicate_key(exc):
            raise AdminInputError(N_('%(id)s is already in the list. Change that row instead.'),
                                  id=licence_id) from exc
        raise
    return row


def delete_entry(session, user, entry_id):
    """Delete a policy row, committed with its audit row. `LookupError` for an unknown id."""
    from models.native import NativeOssLicencePolicy
    from utils.audit import commit_audited_transaction, human_actor
    _require_staff(user)
    row = session.get(NativeOssLicencePolicy, entry_id)
    if row is None:
        raise LookupError('no such oss licence policy row')
    detail = f'Licence policy row deleted: {_summary(row)}.'
    target_id = str(row.id)
    session.delete(row)
    commit_audited_transaction(ACTION_DELETE, target_type=TARGET_TYPE, target_id=target_id, detail=detail,
                               session=session, actor=human_actor(user))


# -- part 2: the views --------------------------------------------------------------------------------------------------

#: The verdicts the installation-wide list and the CSV are about (a deny or a review licence).
ATTENTION = (VERDICT_DENY, VERDICT_REVIEW)
#: A licence the policy has no row for. Shown, never read as an allow (K5).
UNLISTED = 'unlisted'
#: Rows per page of the HTML lists.
PAGE_SIZE = 200
#: The most rows any list or the CSV holds; a bigger result is refused whole, never cut (INV-02's rule).
EXPORT_MAX_ROWS = 50000
ACTION_EXPORT = 'oss_licence_packages_export'

#: Where a verdict sorts on a page: deny, review, not in the list, allow.
_RANK = {VERDICT_DENY: 0, VERDICT_REVIEW: 1, None: 2, VERDICT_ALLOW: 3}


class TooLarge(Exception):
    """A result of more than `EXPORT_MAX_ROWS` rows. A list or an export of it would pass for a complete one."""


def verdict_state(name, policy):
    """What a licence badge says: `allow`, `review`, `deny`, `unlisted` (the policy has no row for the name), or None
    when there is no policy at all (the badge is absent)."""
    if not policy:
        return None
    return verdict_for(name, policy) or UNLISTED


def _page_number(value):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return 1


def _licence_filter():
    """A finding whose own tags name it a licence finding (the class `scan_class_from_tags` reads)."""
    from sqlalchemy import cast
    from sqlalchemy.dialects.postgresql import JSONB
    from models.native import NativeFinding
    return cast(NativeFinding.tags, JSONB).contains(['license'])


def _rank_key(row):
    return (_RANK[row['verdict']], row['licence'].lower(), row['package'].lower(), row['version'])


def _dedupe(found, policy):
    """The licence findings among `found` as one row per package of an environment and licence: the newest scan wins.

    `found` rows carry `title`, `license_name`, `tags`, `component_name`, `component_version`, `environment_id`,
    `scan_date`. The class is read from the tags in Python, the same way the import and the parsers read it, so a
    row the SQL let through that is not a licence finding is dropped here."""
    from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
    kept = {}
    for r in found:
        if scan_class_from_tags(r.tags) != CLASS_LICENSE:
            continue
        name = licence_name_of(r)
        key = (r.environment_id, r.component_name or '', r.component_version or '', key_of(name))
        old = kept.get(key)
        if old is not None and not (r.scan_date is not None and (old[0].scan_date is None
                                                                 or r.scan_date > old[0].scan_date)):
            continue
        kept[key] = (r, name)
    rows = []
    for r, name in kept.values():
        entry = policy.get(key_of(name)) if policy else None
        rows.append({
            'finding_id': r.id, 'package': r.component_name or '', 'version': r.component_version or '',
            'licence': name or '', 'category': (r.license_category or '').strip().lower() or 'unknown',
            'verdict': getattr(entry, 'verdict', None), 'note': getattr(entry, 'note', None),
            'environment_id': r.environment_id, 'environment': r.environment, 'project_id': r.project_id,
            'project': r.project, 'scanner': getattr(r, 'scanner', None) or '', 'scan_date': r.scan_date,
        })
    return rows


def _licence_query(session):
    from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                               NativeTest)
    from services.findings_service import FindingsService
    return (session.query(NativeFinding.id, NativeFinding.title, NativeFinding.license_name,
                          NativeFinding.license_category, NativeFinding.component_name,
                          NativeFinding.component_version, NativeFinding.tags, NativeTest.scan_date,
                          NativeEnvironment.id.label('environment_id'), NativeEnvironment.name.label('environment'),
                          NativeProject.id.label('project_id'), NativeProject.name.label('project'),
                          NativeScanTool.name.label('scanner'))
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
            .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
            .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
            .filter(_licence_filter(), FindingsService._robust_active_filter()))


def _paged(rows, page):
    """`rows` sliced to `page`; `page` None keeps them all (the export)."""
    total = len(rows)
    if page is None:
        return {'rows': rows, 'total': total, 'page': 1, 'pages': 1, 'page_size': max(1, total)}
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(_page_number(page), pages)
    return {'rows': rows[(page - 1) * PAGE_SIZE:page * PAGE_SIZE], 'total': total, 'page': page, 'pages': pages,
            'page_size': PAGE_SIZE}


def project_licences(session, project_id, *, policy=None, environment_id=None, page=1):
    """One project's Licences page: its open licence findings as one row per package, environment and licence, with the
    policy's verdict, deny first, then review, not in the list, allow.

    `environment_id` (already checked to belong to the project by the caller) narrows to that environment; `policy` is
    `policy_map(session)` when the caller has it. Returns {policy_empty, rows (this page), total, page, pages,
    page_size, counts {deny, review, unlisted, allow}}. Statements: the policy (unless given) and one for the findings
    with their tests. `TooLarge` above `EXPORT_MAX_ROWS` findings.
    """
    from models.native import NativeEnvironment
    policy = policy_map(session) if policy is None else policy
    query = _licence_query(session).filter(NativeEnvironment.product_id == project_id)
    if environment_id is not None:
        query = query.filter(NativeEnvironment.id == environment_id)
    found = query.limit(EXPORT_MAX_ROWS + 1).all()
    if len(found) > EXPORT_MAX_ROWS:
        raise TooLarge(len(found))
    rows = _dedupe(found, policy)
    rows.sort(key=lambda row: _rank_key(row) + (row['environment'].lower(), row['environment_id']))
    counts = {'deny': 0, 'review': 0, 'unlisted': 0, 'allow': 0}
    for row in rows:
        counts[row['verdict'] or UNLISTED] += 1
    result = _paged(rows, page)
    result.update(policy_empty=not policy, counts=counts)
    return result


def _like_escaped(text):
    return text.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def denied_packages(session, project_ids=None, *, verdicts=ATTENTION, policy=None, page=None):
    """The installation-wide list: open licence findings whose licence the policy marks one of `verdicts`, one row per
    package, environment and licence, in the projects `project_ids` allows (None: every project, []: none; never
    folded) less the ones the exclusion policy hides (their pages are a 404).

    The SQL narrows to the licence names of those verdicts: the column, or for a row imported before migration 249 the
    name in its title; the verdict itself is decided in Python (`verdict_for`), so the rows and the project page agree.
    `page` None returns every row (the CSV). Returns {policy_empty, rows, total, page, pages, page_size}; `TooLarge`
    above `EXPORT_MAX_ROWS`. Statements: the policy (unless given), the exclusion settings, one for the rows.
    """
    from sqlalchemy import and_, func, or_
    from models.native import NativeEnvironment, NativeFinding
    from services.project_policy_service import ProjectPolicyService
    policy = policy_map(session) if policy is None else policy
    empty = {'rows': [], 'total': 0, 'page': 1, 'pages': 1, 'page_size': PAGE_SIZE, 'policy_empty': not policy}
    wanted = sorted({key for key, entry in policy.items() if entry.verdict in verdicts})
    if not wanted or (project_ids is not None and not list(project_ids)):
        return empty
    title = func.lower(NativeFinding.title)
    by_title = []
    for key in wanted:
        by_title.append(title.like(_like_escaped(key) + ' license in %', escape='\\'))
        by_title.append(title == key + ' license')
    column = func.lower(func.trim(NativeFinding.license_name))
    named = or_(column.in_(wanted),
                and_(or_(NativeFinding.license_name.is_(None), func.trim(NativeFinding.license_name) == ''),
                     or_(*by_title)))
    excluded, included = ProjectPolicyService.get_exclusion_settings()
    query = _licence_query(session).filter(named, ProjectPolicyService.active_project_filter(excluded, included))
    if project_ids is not None:
        query = query.filter(NativeEnvironment.product_id.in_(list(project_ids)))
    found = query.limit(EXPORT_MAX_ROWS + 1).all()
    if len(found) > EXPORT_MAX_ROWS:
        raise TooLarge(len(found))
    rows = [row for row in _dedupe(found, policy) if row['verdict'] in verdicts]
    rows.sort(key=lambda row: (_RANK[row['verdict']], row['project'].lower(), row['environment'].lower(),
                               row['licence'].lower(), row['package'].lower(), row['version'],
                               row['environment_id']))
    result = _paged(rows, page)
    result['policy_empty'] = False
    return result


def export_rows(session, project_ids=None, *, verdicts=ATTENTION, policy=None):
    """The rows of `denied_packages` for the CSV: every one, or `TooLarge`."""
    return denied_packages(session, project_ids, verdicts=verdicts, policy=policy)['rows']


def _get(item, name):
    return item.get(name) if isinstance(item, dict) else getattr(item, name, None)


class _Named:
    """A finding dict or row, read as `licence_name_of` reads a finding."""

    def __init__(self, item):
        self.license_name = _get(item, 'license_name')
        self.title = _get(item, 'title')


def verdicts_for_findings(session, findings):
    """{finding id: verdict state} for the licence findings among `findings` (dicts or rows with `id`, `title`, `tags`
    and optionally `license_name`), for the badge in a list. One policy read, and only when a licence finding is on
    the page; an empty policy is an empty result. A finding that is not a licence finding has no entry."""
    from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
    licence = [f for f in findings if scan_class_from_tags(_get(f, 'tags')) == CLASS_LICENSE]
    if not licence:
        return {}
    policy = policy_map(session)
    if not policy:
        return {}
    return {_get(f, 'id'): verdict_state(licence_name_of(_Named(f)), policy) for f in licence}
