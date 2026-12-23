"""Read-side enrichment for the audit log.

Audit rows are immutable historical facts. Linked objects are current context
that helps an operator navigate; they must never replace or rewrite the event's
stored target/detail fields. The list route loads that context in one bounded
query so a 100-row page cannot turn into 100 relationship lookups.
"""
from flask_babel import gettext
from sqlalchemy.orm import aliased

from utils.helpers import ascii_int


def build_detail_contexts(session, logs):
    """Return bounded current context for review-case and import targets."""
    from models.native import (
        NativeAppUser, NativeEnvironment, NativeFinding, NativeProject,
        NativeReviewCase, NativeScanTool, NativeTest, NativeTestImport,
    )
    from services.review_case_service import CASE_TYPE_LABELS

    wanted_cases = {}
    wanted_imports = {}
    for log in logs:
        target_type = getattr(log, 'target_type', None)
        if target_type not in ('review_case', 'test_import'):
            continue
        raw_id = getattr(log, 'target_id', None)
        try:
            target_id = int(raw_id)
        except (TypeError, ValueError):
            target_id = None
        if target_type == 'review_case':
            wanted_cases[log.id] = target_id
        else:
            wanted_imports[log.id] = target_id

    contexts = {}
    case_ids = sorted({case_id for case_id in wanted_cases.values()
                       if case_id is not None})

    by_case = {}
    if case_ids:
        resolver = aliased(NativeAppUser)
        rows = (
            session.query(
                NativeReviewCase.id.label('case_id'),
                NativeReviewCase.case_type,
                NativeReviewCase.status,
                NativeReviewCase.resolution,
                NativeReviewCase.source_ref,
                NativeFinding.id.label('finding_id'),
                NativeFinding.title.label('finding_title'),
                NativeFinding.severity.label('finding_severity'),
                NativeEnvironment.id.label('environment_id'),
                NativeEnvironment.name.label('environment_name'),
                NativeProject.id.label('project_id'),
                NativeProject.name.label('project_name'),
                resolver.username.label('resolver_username'),
                resolver.first_name.label('resolver_first_name'),
                resolver.last_name.label('resolver_last_name'),
                resolver.email.label('resolver_email'),
            )
            .outerjoin(NativeFinding, NativeFinding.id == NativeReviewCase.finding_id)
            .outerjoin(NativeTest, NativeTest.id == NativeFinding.test_id)
            .outerjoin(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .outerjoin(NativeProject, NativeProject.id == NativeReviewCase.product_id)
            .outerjoin(resolver, resolver.id == NativeReviewCase.resolved_by_id)
            .filter(NativeReviewCase.id.in_(case_ids))
            .all()
        )
        for row in rows:
            resolver_name = ' '.join(filter(None, (
                row.resolver_first_name, row.resolver_last_name)))
            by_case[row.case_id] = {
                'kind': 'review_case',
                'available': True,
                'target_id': row.case_id,
                'case_type': row.case_type,
                'case_type_label': CASE_TYPE_LABELS.get(row.case_type, row.case_type),
                'status': row.status,
                'resolution': row.resolution,
                'source_ref': row.source_ref,
                'finding_id': row.finding_id,
                'finding_title': row.finding_title,
                'finding_severity': row.finding_severity,
                'environment_id': row.environment_id,
                'environment_name': row.environment_name,
                'project_id': row.project_id,
                'project_name': row.project_name,
                'resolver_name': resolver_name or row.resolver_username or row.resolver_email,
                'resolver_email': row.resolver_email,
            }

    for log in logs:
        if log.id not in wanted_cases:
            continue
        case_id = wanted_cases[log.id]
        context = dict(by_case.get(case_id, {
            'kind': 'review_case',
            'available': False,
            'target_id': case_id,
        }))
        # This is evidence attached to the current case record, not a rewrite
        # of the immutable audit actor. Historical role cannot be recovered.
        if (getattr(log, 'actor_type', 'anonymous') == 'anonymous'
                and context.get('resolver_email')):
            context['legacy_actor_evidence'] = {
                'source': 'review_case.resolved_by_id',
                'name': context.get('resolver_name'),
                'email': context.get('resolver_email'),
                'role': None,
            }
        contexts[log.id] = context

    import_ids = sorted({import_id for import_id in wanted_imports.values()
                         if import_id is not None})
    by_import = {}
    if import_ids:
        rows = (
            session.query(
                NativeTestImport.id.label('import_id'),
                NativeTestImport.created,
                NativeTestImport.status,
                NativeTestImport.diagnostics,
                NativeTestImport.findings_new,
                NativeTestImport.findings_closed,
                NativeTestImport.findings_reactivated,
                NativeTestImport.findings_untouched,
                NativeTestImport.import_channel,
                NativeTestImport.initiator_type,
                NativeTestImport.initiator_name,
                NativeTestImport.initiator_email,
                NativeTestImport.api_token_id,
                NativeTestImport.api_token_prefix,
                NativeTestImport.executor_name,
                NativeTest.id.label('test_id'),
                NativeTest.title.label('test_title'),
                NativeTest.branch_tag,
                NativeTest.commit_hash,
                NativeTest.build_id,
                NativeEnvironment.id.label('environment_id'),
                NativeEnvironment.name.label('environment_name'),
                NativeProject.id.label('project_id'),
                NativeProject.name.label('project_name'),
                NativeScanTool.name.label('scan_tool_name'),
            )
            .join(NativeTest, NativeTest.id == NativeTestImport.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
            .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
            .filter(NativeTestImport.id.in_(import_ids))
            .all()
        )
        for row in rows:
            by_import[row.import_id] = {
                'kind': 'test_import',
                'available': True,
                **row._asdict(),
            }

    for log_id, import_id in wanted_imports.items():
        contexts[log_id] = dict(by_import.get(import_id, {
            'kind': 'test_import',
            'available': False,
            'target_id': import_id,
        }))
    return contexts


# The actor types log_action() writes; anything else in the query string is ignored.
ACTOR_TYPES = ('human', 'api_token', 'system', 'anonymous')

# Most project/environment/token ids a scope filter may expand to. A name search
# that matches more than this is too broad to mean anything and would otherwise
# turn into an unbounded IN list.
_MAX_SCOPE_IDS = 500


def read_audit_filters(args):
    """Parse the audit filter vocabulary. Returns (filters, errors).

    The list page and the CSV export both call this, so they always agree on
    what a query string means. A value that cannot be parsed is an error, not a
    dropped filter: a mistyped date used to be ignored, and the export then
    silently covered the whole history instead of the range that was asked for.
    Dates are calendar days in UTC, both ends inclusive.
    """
    from datetime import datetime

    raw = args.to_dict() if hasattr(args, 'to_dict') else dict(args or {})

    def _get(key):
        val = raw.get(key, '')
        return str(val).strip() if val is not None else ''

    filters, errors = {}, []
    for key in ('user', 'action', 'token_query', 'target_type', 'target_id', 'project'):
        value = _get(key)
        if value:
            filters[key] = value

    actor_type = _get('actor_type')
    if actor_type:
        if actor_type in ACTOR_TYPES:
            filters['actor_type'] = actor_type
        else:
            errors.append(gettext('Unknown actor type: %(value)s', value=actor_type))

    for key, label in (('token_id', gettext('API token ID')), ('environment_id', gettext('Environment ID'))):
        value = _get(key)
        if value:
            number = ascii_int(value)
            if number is not None:
                filters[key] = number
            else:
                errors.append(gettext('%(label)s must be a number: %(value)s', label=label, value=value[:40]))

    q = _get('q') or _get('detail')
    if q:
        filters['q'] = q

    for key, label in (('date_from', gettext('From date')), ('date_to', gettext('To date'))):
        value = _get(key)
        if not value:
            continue
        try:
            datetime.strptime(value, '%Y-%m-%d')
        except ValueError:
            errors.append(gettext('%(label)s is not a date (YYYY-MM-DD): %(value)s', label=label, value=value))
            continue
        filters[key] = value
    if filters.get('date_from') and filters.get('date_to') and filters['date_from'] > filters['date_to']:
        errors.append(gettext('From date is after To date.'))

    return filters, errors


def _escape_like(val):
    return (val or '').replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def _scope_clause(env_ids, project_ids=None):
    """Audit rows whose target belongs to one of `env_ids` (or `project_ids`).

    An audit row names its target by type and id, so "which project is this
    about" is answered per target type: findings, imports, AI reviews, review
    cases and manual scans through their environment; project targets (logged
    as target_type 'product', the pre-rename name) and scan streams ('env:<id>')
    directly. Other target types (settings, users, branding, ...) belong to no
    project and never match a project or environment filter.

    Each branch is `target_id IN (ids in scope, as text)`: PostgreSQL hashes the
    set once and probes it per row. The first version cast every row's free-text
    target_id to an integer under a regex guard and joined per row; the list's
    count took 2-4 s on 150k rows (AUDIT-06 measurement). Writers store ids as
    str(int), so the text comparison is exact.
    """
    from sqlalchemy import String, and_, cast, or_, select
    from models.dashboard import AIReview, AuditLog
    from models.manual_scan import ManualScanJob
    from models.native import (NativeFinding, NativeIssueGroup, NativeIssueGroupMember, NativeReviewCase, NativeTest,
                               NativeTestImport)

    in_envs = NativeTest.environment_id.in_(env_ids)

    def ids(column, *joins):
        query = select(cast(column, String))
        for target, onclause in joins:
            query = query.join(target, onclause)
        return query

    finding_ids = ids(NativeFinding.id, (NativeTest, NativeTest.id == NativeFinding.test_id)).where(in_envs)
    clauses = [
        and_(AuditLog.target_type == 'finding', AuditLog.target_id.in_(finding_ids)),
        and_(AuditLog.target_type == 'ai_review', AuditLog.target_id.in_(
            ids(AIReview.id, (NativeFinding, NativeFinding.id == AIReview.finding_id),
                (NativeTest, NativeTest.id == NativeFinding.test_id)).where(in_envs))),
        and_(AuditLog.target_type == 'test_import', AuditLog.target_id.in_(
            ids(NativeTestImport.id, (NativeTest, NativeTest.id == NativeTestImport.test_id))
            .where(in_envs))),
        and_(AuditLog.target_type == 'review_case', AuditLog.target_id.in_(
            ids(NativeReviewCase.id, (NativeFinding, NativeFinding.id == NativeReviewCase.finding_id),
                (NativeTest, NativeTest.id == NativeFinding.test_id)).where(in_envs))),
        and_(AuditLog.target_type == 'manual_scan_job', AuditLog.target_id.in_(
            ids(ManualScanJob.id).where(ManualScanJob.environment_id.in_(env_ids)))),
        and_(AuditLog.target_type == 'scan_stream',
             AuditLog.target_id.in_([f'env:{env_id}' for env_id in env_ids])),
        # INTG-12 part D: an SCA group's rows (`issue_group`, the group's id) belong to the environments its members
        # are in; by Project below.
        and_(AuditLog.target_type == 'issue_group', AuditLog.target_id.in_(
            ids(NativeIssueGroupMember.group_id, (NativeFinding, NativeFinding.id == NativeIssueGroupMember.finding_id),
                (NativeTest, NativeTest.id == NativeFinding.test_id)).where(in_envs))),
    ]
    if project_ids:
        clauses.append(and_(AuditLog.target_type == 'issue_group', AuditLog.target_id.in_(
            ids(NativeIssueGroup.id).where(NativeIssueGroup.project_id.in_([int(i) for i in project_ids])))))
        clauses.append(and_(AuditLog.target_type.in_(('product', 'project')),
                            AuditLog.target_id.in_([str(i) for i in project_ids])))
    return or_(*clauses)


def _resolve_project_ids(session, value):
    """A project filter is an ID or a name fragment. Returns a bounded id list."""
    from models.native import NativeProject
    number = ascii_int(value)
    if number is not None:
        return [number]
    rows = (session.query(NativeProject.id)
            .filter(NativeProject.name.ilike(f'%{_escape_like(value)}%', escape='\\'))
            .limit(_MAX_SCOPE_IDS).all())
    return [row.id for row in rows]


def _resolve_token_ids(session, value):
    """API keys whose name contains `value`, so a key can be found by its name."""
    from models.dashboard import ApiToken
    rows = (session.query(ApiToken.id)
            .filter(ApiToken.name.ilike(f'%{_escape_like(value)}%', escape='\\'))
            .limit(_MAX_SCOPE_IDS).all())
    return [row.id for row in rows]


def build_audit_query(session, filters=None):
    """The filtered audit query, newest first with id as the tie-breaker."""
    from datetime import datetime, time
    from sqlalchemy import false, or_
    from models.dashboard import AuditLog
    from models.native import NativeEnvironment

    filters = filters or {}
    query = session.query(AuditLog)

    if filters.get('date_from'):
        day = datetime.strptime(filters['date_from'], '%Y-%m-%d').date()
        query = query.filter(AuditLog.timestamp >= datetime.combine(day, time.min))
    if filters.get('date_to'):
        day = datetime.strptime(filters['date_to'], '%Y-%m-%d').date()
        query = query.filter(AuditLog.timestamp <= datetime.combine(day, time.max))

    if filters.get('actor_type'):
        query = query.filter(AuditLog.actor_type == filters['actor_type'])
    if filters.get('action'):
        query = query.filter(AuditLog.action == filters['action'])

    user = filters.get('user')
    if user:
        like = f'%{_escape_like(user)}%'
        query = query.filter(or_(AuditLog.user_email.ilike(like, escape='\\'),
                                 AuditLog.user_name.ilike(like, escape='\\')))

    if filters.get('token_id') is not None:
        query = query.filter(AuditLog.api_token_id == filters['token_id'])

    # A key is found by its ID, its masked prefix, or its name.
    token_query = filters.get('token_query')
    if token_query:
        conditions = [AuditLog.api_token_prefix.ilike(f'%{_escape_like(token_query)}%', escape='\\')]
        token_ids = _resolve_token_ids(session, token_query)
        token_number = ascii_int(token_query)
        if token_number is not None:
            token_ids.append(token_number)
        if token_ids:
            conditions.append(AuditLog.api_token_id.in_(token_ids))
        query = query.filter(or_(*conditions))

    if filters.get('target_type'):
        query = query.filter(AuditLog.target_type == filters['target_type'])
    if filters.get('target_id'):
        query = query.filter(AuditLog.target_id == str(filters['target_id']))

    project = filters.get('project')
    if project:
        project_ids = _resolve_project_ids(session, project)
        if not project_ids:
            query = query.filter(false())
        else:
            env_ids = [row.id for row in session.query(NativeEnvironment.id)
                       .filter(NativeEnvironment.product_id.in_(project_ids)).all()]
            query = query.filter(_scope_clause(env_ids, project_ids=project_ids))
    if filters.get('environment_id') is not None:
        query = query.filter(_scope_clause([filters['environment_id']]))

    q = filters.get('q')
    if q:
        query = query.filter(AuditLog.detail.ilike(f'%{_escape_like(q)}%', escape='\\'))

    return query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
