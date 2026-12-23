"""Import and preflight calls the API refused, made visible on the server (SCANS-10, first half).

Before this, a CI upload that got a 4xx/5xx left a trace only in the job log:
`require_token()` and every except branch of the v2/v3 import routes answered
with JSON and wrote nothing. Now each refusal is one upsert into
`n_upload_rejection` (models.dashboard.UploadRejection), one row per hour and
fingerprint, so a retry storm or a 401 flood is a row with a count.

Recording:
- `record_response()` is the blueprints' `after_request` hook (v2 and v3), so
  every way out is seen: the token check, the route's except branches, the
  rate limiter, a 413 and an uncaught 500. A route names the reason with
  `mark(code)`; without one the code is derived from the status.
- It never raises and never changes the response. It writes on its own
  connection and transaction (`db.engine.begin()`), so a route's rollback
  cannot take the row and the request's session is never touched.
- Fields are read from `request.form` as sent. `request.files` is never read;
  the token, any part of an invalid one, the Authorization header and the
  client address are never stored. Every text is stripped of line breaks and
  control characters and capped, because an unauthenticated request is
  untrusted input (organizer decision 3).
- Unauthenticated refusals open at most UPLOAD_REJECTION_ANON_ROWS_PER_HOUR
  distinct rows an hour; the rest are counted on that hour's one overflow row.
  Authenticated ones are not capped: the token is known and rate-limited.

Warnings (CIH-01 part 2, K2 b): an accepted (2xx) preflight or import that answered with a `warnings` list also
leaves one row per warning kind, `http_status=200` and `error_code='warning:<kind>'` (`WARNING_KINDS`), in the same
table, with the same fields, fingerprint counter and retention. The import pipeline names the kind with
`mark_warning(kind)`; `record_response()` writes the marks of a 2xx answer, one row per kind. A warning row holds the
form fields as sent and the kind, never a `detail`: the warning texts quote what the client sent (a repository
address can carry credentials), so they are not stored. Every reader of refusals filters `http_status >= 400`:
`upload_rejections()`, `stream_rejections()`, `new_rejections()` and `ci_upload_health_service`; only the CIH-01
pages read warnings, through `WARNING_CODE_PREFIX`.

Reading: `upload_rejections()` for /metrics/operations and
`stream_rejections()` for the project page's Scan coverage panel.
Retention: `prune()`, from the daily `upload_health` job in app.py.
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import unicodedata
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, func, or_, select, tuple_

from utils.errors import N_

logger = logging.getLogger(__name__)

ANON_ROWS_SETTING = 'UPLOAD_REJECTION_ANON_ROWS_PER_HOUR'
RETENTION_SETTING = 'UPLOAD_REJECTION_RETENTION_DAYS'
DEFAULT_ANON_ROWS_PER_HOUR = 200
DEFAULT_RETENTION_DAYS = 30
PRUNE_BATCH = 5000
#: The daily job's claim (`ScheduledJobClaim.job_name`) and the Job Health names of its two parts.
CLAIM_JOB_NAME = 'upload_health_digest'
PRUNE_JOB_NAME = 'upload_rejection_prune'
DIGEST_JOB_NAME = 'upload_health_digest'

OVERFLOW_CODE = 'overflow'
_OVERFLOW_FINGERPRINT = hashlib.sha256(b'n_upload_rejection:anonymous-overflow').hexdigest()
_OVERFLOW_DETAIL = ('Unauthenticated refusals above the hourly limit (UPLOAD_REJECTION_ANON_ROWS_PER_HOUR); '
                    'counted here, their fields are not kept.')

#: request.endpoint -> the `endpoint` column. Only these are recorded.
ENDPOINTS = {
    'api_v3.import_scan': ('v3', 'import'),
    'api_v3.import_scan_preflight': ('v3', 'preflight'),
    'api_v2.import_scan_api': ('v2', 'import'),
    'api_v2.reimport_scan_api': ('v2', 'reimport'),
}

#: Column -> the form field it is read from. v2's names mean one level lower than v3's
#: (routes/api_v2.import_scan_api): its product_type_name is the Product, product_name the Project,
#: and project_name (else engagement_name) the Environment.
_V3_FIELDS = {'product_name': ('product_name',), 'project_name': ('project_name',),
              'environment': ('environment',), 'test_title': ('test_title',), 'service': ('service',),
              'scan_type': ('scan_type',)}
_V2_FIELDS = {'product_name': ('product_type_name',), 'project_name': ('product_name',),
              'environment': ('project_name', 'engagement_name'), 'test_title': ('test_title',),
              'service': ('service',), 'scan_type': ('scan_type',)}
_FIELD_LIMITS = {'product_name': 255, 'project_name': 255, 'environment': 255, 'test_title': 255,
                 'service': 255, 'scan_type': 100}
_STATUS_CODES = {413: 'too_large', 429: 'rate_limited'}

#: CIH-01 K2 b: a warning row's `error_code` is this prefix + a kind, its `http_status` is `WARNING_STATUS`.
WARNING_CODE_PREFIX = 'warning:'
WARNING_STATUS = 200
#: The warning kinds the import pipeline may mark, in the order the page lists them, with the page's label
#: (marked for translation here; the page translates the stored kind through `warning_label`).
WARNING_KINDS = {
    'not_counted': N_('Report not counted by the preflight'),
    'format_invalid': N_('Not a valid report for this scanner'),
    'repository_url': N_('Repository address problem'),
    'source_root': N_('source_root has no effect'),
    'environment_similar': N_('New environment resembles an existing one'),
    'visited_urls': N_('Visit evidence not used'),
    'content_index': N_('Content index not used'),
}
_CORRELATION_RE = re.compile(r'[^0-9A-Za-z\-]')


# -- recording ------------------------------------------------------------------------------------------------------

def mark(code: str) -> None:
    """Name why this request is being refused; the after_request hook stores it as `error_code`."""
    from flask import g
    g.upload_rejection_code = code


def mark_warning(kind: str) -> None:
    """Name a warning this 2xx answer carries; `record_response` writes one `warning:<kind>` row per kind.

    A kind outside `WARNING_KINDS` is a programming error and is ignored (logged) rather than stored. Outside a
    request nothing is marked. The warning text is never given here: it quotes what the client sent.
    """
    from flask import g, has_request_context
    if not has_request_context():
        return
    if kind not in WARNING_KINDS:
        logger.warning('[UPLOAD_REJECTION] unknown warning kind %r ignored', kind)
        return
    kinds = getattr(g, 'upload_rejection_warnings', None)
    if kinds is None:
        kinds = g.upload_rejection_warnings = []
    if kind not in kinds:
        kinds.append(kind)


def warning_label(code):
    """The page's text for a stored `warning:<kind>` code (translated at call time); the kind itself if unknown."""
    from flask_babel import gettext
    kind = str(code or '')[len(WARNING_CODE_PREFIX):]
    label = WARNING_KINDS.get(kind)
    return gettext(label) if label else kind


def mark_import_recorded() -> None:
    """This answer is >= 400 but the upload was accepted and has its `n_test_import` row.

    A `format_invalid` import answers 422 after writing that row; coverage shows it as `failed` and
    the audit log has its `api_*_rejected` row, so it is not copied here.
    """
    from flask import g
    g.upload_rejection_skip = True


def clean_text(value, limit):
    """`value` as one line of printable text, at most `limit` characters; None when nothing is left.

    Line breaks, tabs and other control characters become a space and format characters (bidi
    overrides, zero-width) are dropped, so a stored value can neither start a new line in a log or
    an e-mail nor reorder the text around it.
    """
    if value is None:
        return None
    out = []
    for ch in str(value):
        category = unicodedata.category(ch)
        if category in ('Cc', 'Zl', 'Zp'):
            out.append(' ')
        elif category not in ('Cf', 'Cs', 'Co', 'Cn'):
            out.append(ch)
    text = re.sub(r' {2,}', ' ', ''.join(out)).strip()
    return text[:limit] or None


def record_response(response):
    """`after_request` hook for the v2 and v3 API blueprints. Returns `response` unchanged, always."""
    try:
        if response.status_code >= 400:
            _record_current_request(response)
        elif 200 <= response.status_code < 300:
            _record_current_warnings()
    except Exception as exc:  # a failure to record must never become the client's failure
        logger.warning('[UPLOAD_REJECTION] could not record a refused upload: %s', type(exc).__name__)
    finally:
        # `g` lives as long as the app context; where one outlives the request (tests, CLI), a code
        # left here would label the next request.
        try:
            from flask import g
            for name in ('upload_rejection_code', 'upload_rejection_skip', 'upload_rejection_token',
                         'upload_rejection_warnings'):
                g.pop(name, None)
        except Exception:
            pass
    return response


def _record_current_warnings():
    """CIH-01 K2 b: one `warning:<kind>` row per kind marked on an accepted request (no detail, no body)."""
    from flask import g, request
    kinds = getattr(g, 'upload_rejection_warnings', None)
    target = ENDPOINTS.get(request.endpoint)
    if not kinds or target is None:
        return
    api_version, endpoint = target
    token = getattr(g, 'api_token', None) or getattr(g, 'upload_rejection_token', None)
    auth_presented = bool(request.headers.get('Authorization') or request.headers.get('X-API-Key'))
    fields = _form_fields(request, api_version)
    for kind in kinds:
        record_rejection(api_version=api_version, endpoint=endpoint, http_status=WARNING_STATUS,
                         error_code=WARNING_CODE_PREFIX + kind, detail=None, token=token,
                         auth_presented=auth_presented, fields=fields)


def _record_current_request(response):
    from flask import g, request
    target = ENDPOINTS.get(request.endpoint)
    if target is None or getattr(g, 'upload_rejection_skip', False):
        return
    api_version, endpoint = target
    status = response.status_code
    body = response.get_json(silent=True) if response.is_json else None
    body = body if isinstance(body, dict) else {}
    token = getattr(g, 'api_token', None) or getattr(g, 'upload_rejection_token', None)
    # A rate-limited flood is only counted: its body is never read (no form parse, no file stream),
    # and it is recorded without fields or token, so the whole hour folds into one unauthenticated row.
    rate_limited = status == 429
    record_rejection(
        api_version=api_version,
        endpoint=endpoint,
        http_status=status,
        error_code=getattr(g, 'upload_rejection_code', None) or _STATUS_CODES.get(status) or f'http_{status}',
        detail=body.get('detail') or body.get('message') or body.get('error'),
        correlation_id=body.get('correlation_id'),
        token=None if rate_limited else token,
        auth_presented=bool(request.headers.get('Authorization') or request.headers.get('X-API-Key')),
        fields={} if rate_limited else _form_fields(request, api_version),
    )


class _DiscardedUpload(io.BytesIO):
    """A file part's stream that keeps nothing: the report is never buffered for a refused request."""

    def write(self, data):
        return len(data)


def _discarding_stream(*_args, **_kwargs):
    return _DiscardedUpload()


def _form_fields(request, api_version):
    """The identifying fields as sent. A body that cannot be read (413) leaves them empty.

    A request refused before the route read its body (401, 403) is parsed here with a stream factory
    that discards file parts, so an unauthenticated upload costs no memory or temp file for its
    report; only the small text fields are kept (Flask's MAX_FORM_MEMORY_SIZE bounds them). A 429 is
    never read at all (`_record_current_request`).
    """
    try:
        if 'form' not in request.__dict__:
            request._get_file_stream = _discarding_stream
        form = request.form
    except Exception:
        return {}
    mapping = _V3_FIELDS if api_version == 'v3' else _V2_FIELDS
    fields = {}
    for column, names in mapping.items():
        for name in names:
            value = form.get(name)
            if isinstance(value, str) and value.strip():
                fields[column] = value
                break
    return fields


def _token_identity(token):
    """(api_token_id, api_token_prefix) of a *resolved* token. The legacy API_KEY has no row (id 0)."""
    if token is None:
        return None, None
    token_id = getattr(token, 'id', None)
    if not isinstance(token_id, int) or token_id <= 0:
        token_id = None
    return token_id, clean_text(getattr(token, 'token_prefix', None), 16)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def record_rejection(*, api_version, endpoint, http_status, error_code, detail=None, correlation_id=None,
                     token=None, auth_presented=False, fields=None, now=None) -> bool:
    """Count one refused call. True when it was written; False (logged, never raised) when it was not."""
    try:
        _write(api_version=api_version, endpoint=endpoint, http_status=int(http_status),
               error_code=clean_text(error_code, 64) or f'http_{int(http_status)}',
               detail=clean_text(detail, 500),
               correlation_id=(_CORRELATION_RE.sub('', str(correlation_id))[:16] or None) if correlation_id else None,
               token=token, auth_presented=bool(auth_presented), fields=fields or {}, now=now or _now())
        return True
    except Exception as exc:
        logger.warning('[UPLOAD_REJECTION] not recorded (%s %s %s): %s',
                       api_version, endpoint, http_status, type(exc).__name__)
        return False


def _write(*, api_version, endpoint, http_status, error_code, detail, correlation_id, token, auth_presented,
           fields, now):
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from models import db
    from models.dashboard import UploadRejection

    table = UploadRejection.__table__
    token_id, token_prefix = _token_identity(token)
    values = {column: clean_text(fields.get(column), limit) for column, limit in _FIELD_LIMITS.items()}
    row = dict(
        api_version=api_version, endpoint=endpoint, http_status=http_status, error_code=error_code,
        api_token_id=token_id, api_token_prefix=token_prefix, auth_presented=auth_presented, **values)
    fingerprint = hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()
    bucket = now.replace(minute=0, second=0, microsecond=0)

    with db.engine.begin() as conn:
        if token is None:
            # Unauthenticated: an existing fingerprint only counts up; a new one may open a row only
            # while the hour is under the cap, otherwise it is counted on the overflow row.
            counted = conn.execute(
                table.update()
                .where(table.c.bucket_start == bucket, table.c.fingerprint == fingerprint)
                .values(occurrences=table.c.occurrences + 1, last_at=now, detail=detail,
                        correlation_id=correlation_id)).rowcount
            if counted:
                return
            opened = conn.execute(
                select(func.count()).select_from(table).where(
                    table.c.bucket_start == bucket, table.c.api_token_id.is_(None),
                    table.c.api_token_prefix.is_(None), table.c.error_code != OVERFLOW_CODE)).scalar()
            if opened >= _anon_rows_per_hour(conn):
                fingerprint, detail, correlation_id = _OVERFLOW_FINGERPRINT, _OVERFLOW_DETAIL, None
                row = dict(api_version=api_version, endpoint=endpoint, http_status=http_status,
                           error_code=OVERFLOW_CODE, api_token_id=None, api_token_prefix=None,
                           auth_presented=auth_presented)
        project_id, environment_id = _resolve(conn, row.get('project_name'), row.get('environment'))
        stmt = pg_insert(table).values(
            bucket_start=bucket, fingerprint=fingerprint, first_at=now, last_at=now, occurrences=1,
            detail=detail, correlation_id=correlation_id, project_id=project_id,
            environment_id=environment_id, **row)
        conn.execute(stmt.on_conflict_do_update(
            index_elements=[table.c.bucket_start, table.c.fingerprint],
            set_={'occurrences': table.c.occurrences + 1, 'last_at': stmt.excluded.last_at,
                  'detail': stmt.excluded.detail, 'correlation_id': stmt.excluded.correlation_id}))


def _anon_rows_per_hour(conn):
    """The cap, read on this connection (SettingsService would use the request's session)."""
    from models.dashboard import SystemSetting
    raw = conn.execute(select(SystemSetting.value).where(SystemSetting.key == ANON_ROWS_SETTING)).scalar()
    if raw is None:
        raw = os.environ.get(ANON_ROWS_SETTING)
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_ANON_ROWS_PER_HOUR
    return max(value, 0)


def _resolve(conn, project_name, environment_name):
    """Read-only name lookup: the project (live name, then a former one) and its environment."""
    from models.native import (NativeEnvironment, NativeEnvironmentNameHistory, NativeProject,
                               NativeProjectNameHistory)
    if not project_name:
        return None, None
    project_id = conn.execute(select(NativeProject.id).where(NativeProject.name == project_name).limit(1)).scalar()
    if project_id is None:
        project_id = conn.execute(
            select(NativeProjectNameHistory.product_id)
            .where(NativeProjectNameHistory.old_name == project_name)
            .order_by(NativeProjectNameHistory.changed_at.desc()).limit(1)).scalar()
    if project_id is None or not environment_name:
        return project_id, None
    environment_id = conn.execute(
        select(NativeEnvironment.id)
        .where(NativeEnvironment.product_id == project_id, NativeEnvironment.name == environment_name)
        .limit(1)).scalar()
    if environment_id is None:
        environment_id = conn.execute(
            select(NativeEnvironmentNameHistory.environment_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeEnvironmentNameHistory.environment_id)
            .where(NativeEnvironmentNameHistory.old_name == environment_name,
                   NativeEnvironment.product_id == project_id)
            .order_by(NativeEnvironmentNameHistory.changed_at.desc()).limit(1)).scalar()
    return project_id, environment_id


# -- reading --------------------------------------------------------------------------------------------------------

def _status_code(row):
    return f'{row.http_status} {row.error_code}'


def _token_label(token_id, prefix, names):
    if token_id is not None:
        return names.get(token_id) or f'token #{token_id}'
    if prefix == 'legacy':
        return 'API_KEY (legacy)'
    return None


def upload_rejections(session, *, project_ids, days, include_unresolved, now=None) -> dict:
    """The Operations page's "Rejected uploads" section, over the last `days` days.

    `project_ids` is the page's authorized scope; rows of other projects are never read. Rows whose
    project could not be resolved belong to no project, so they are read only when
    `include_unresolved` (no project filter on the page). Raises on a failed query: the caller shows
    "unavailable", not "no rejections".

    One statement (MCON-07; it was five or six): the three groupings -- by project, by token and status, and by the
    sent names of unresolved rows -- are the grouping sets of one ``GROUP BY``, and each group's latest row (its
    status and detail, latest ``last_at`` then highest id) is the first element of an ordered ``array_agg``.
    """
    from sqlalchemy.dialects.postgresql import aggregate_order_by, array_agg
    from models.dashboard import ApiToken, UploadRejection as R
    from models.native import NativeProject

    since = (now or _now()) - timedelta(days=days)
    ids = sorted({int(p) for p in project_ids})
    scope = [R.project_id.in_(ids)] if ids else []
    if include_unresolved:
        scope.append(R.project_id.is_(None))
    if not scope:
        return {'total': 0, 'by_project': [], 'by_token': [], 'unresolved': []}
    # CIH-01: a 200 `warning:<kind>` row is no refusal.
    in_window = and_(R.last_at >= since, R.http_status >= 400, or_(*scope))

    stream = func.concat_ws('|', func.coalesce(R.environment, ''), func.coalesce(R.test_title, ''),
                            func.coalesce(R.service, ''), func.coalesce(R.scan_type, ''))
    unresolved_row = R.project_id.is_(None)

    def latest(col):
        return array_agg(aggregate_order_by(col, R.last_at.desc(), R.id.desc()))[1]

    # The third set is always grouped (every selected column must belong to a set); without `include_unresolved`
    # the window holds no unresolved row, and its groups are skipped below.
    sets = [tuple_(R.project_id, NativeProject.name),
            tuple_(R.api_token_id, R.api_token_prefix, R.http_status, R.error_code, ApiToken.name),
            tuple_(unresolved_row, R.product_name, R.project_name)]
    rows = (session.query(
                func.grouping(R.project_id).label('not_by_project'),
                func.grouping(R.api_token_prefix).label('not_by_token'),
                func.grouping(R.product_name).label('not_unresolved'),
                R.project_id, NativeProject.name.label('project_db_name'),
                R.api_token_id, R.api_token_prefix, R.http_status, R.error_code, ApiToken.name.label('token_name'),
                unresolved_row.label('is_unresolved'), R.product_name, R.project_name,
                func.sum(R.occurrences).label('total'), func.max(R.last_at).label('last_at'),
                func.count(func.distinct(stream)).label('streams'),
                latest(R.http_status).label('latest_status'), latest(R.error_code).label('latest_code'),
                latest(R.detail).label('latest_detail'))
            .select_from(R)
            .outerjoin(NativeProject, NativeProject.id == R.project_id)
            .outerjoin(ApiToken, ApiToken.id == R.api_token_id)
            .filter(in_window)
            .group_by(func.grouping_sets(*sets))
            .all())

    def last_code(row):
        return f'{row.latest_status} {row.latest_code}'

    by_project, tokens, unresolved = [], {}, []
    for row in rows:
        if not row.not_by_project:
            # A row whose project is gone has no name: the join used to drop it.
            if row.project_id is None or row.project_db_name is None:
                continue
            by_project.append({
                'project_id': row.project_id, 'project_name': row.project_db_name, 'count': int(row.total or 0),
                'last_at': row.last_at, 'streams': int(row.streams or 0), 'last': last_code(row),
                'last_detail': row.latest_detail,
            })
        elif not row.not_by_token:
            token_id, prefix, total = row.api_token_id, row.api_token_prefix, int(row.total or 0)
            names = {token_id: row.token_name} if token_id is not None and row.token_name is not None else {}
            entry = tokens.setdefault((token_id, prefix), {
                'token_id': token_id, 'prefix': prefix, 'name': _token_label(token_id, prefix, names),
                'count': 0, 'last_at': row.last_at, 'top': None, '_top_count': -1})
            entry['count'] += total
            entry['last_at'] = max(entry['last_at'], row.last_at)
            if total > entry['_top_count']:
                entry['top'], entry['_top_count'] = f'{row.http_status} {row.error_code}', total
        elif include_unresolved and not row.not_unresolved and row.is_unresolved:
            unresolved.append({'product_name': row.product_name, 'project_name': row.project_name,
                               'count': int(row.total or 0), 'last_at': row.last_at, 'last': last_code(row),
                               'last_detail': row.latest_detail})

    by_project.sort(key=lambda r: (-r['count'], r['project_name'].lower()))
    by_token = sorted(({k: v for k, v in e.items() if k != '_top_count'} for e in tokens.values()),
                      key=lambda r: (-r['count'], r['name'] or '~'))
    unresolved.sort(key=lambda r: r['last_at'], reverse=True)
    unresolved.sort(key=lambda r: -r['count'])

    return {'total': sum(e['count'] for e in by_token), 'by_project': by_project, 'by_token': by_token,
            'unresolved': unresolved}


def stream_rejections(session, *, project_id, environment_id=None, coverage, shown=5, days=7, now=None) -> list:
    """Attach the last `days` days' refusals to the Scan coverage panel's streams.

    A refusal belongs to a stream when environment, test title and service are equal and the sent
    scan_type is one of the stream's scanner names or aliases (`scanner_catalog_service.name_keys`).
    Each of the first `shown` coverage rows gets `rejections` ({count, last, last_at, detail}) when it
    has any. Returns the refusals that did not land on a shown row -- a new stream's first upload,
    or a stream below the panel's cut -- newest first, grouped by what was sent.
    """
    from models.dashboard import ApiToken, UploadRejection as R
    from models.native import NativeScanTool
    from services.scanner_catalog_service import name_keys, normalize_scanner_name

    since = (now or _now()) - timedelta(days=days)
    query = session.query(R).filter(R.project_id == project_id, R.last_at >= since, R.http_status >= 400)
    if environment_id:
        query = query.filter(R.environment_id == environment_id)
    rows = query.order_by(R.last_at.desc(), R.id.desc()).all()
    if not rows:
        return []

    tool_ids = {c.get('scan_tool_id') for c in coverage[:shown] if c.get('scan_tool_id')}
    keys = {t.id: name_keys(t) for t in session.query(NativeScanTool).filter(NativeScanTool.id.in_(tool_ids))} \
        if tool_ids else {}

    def matches(stream, row):
        return (row.environment_id is not None and stream.get('environment_id') == row.environment_id
                and (stream.get('test_title') or '') == (row.test_title or '')
                and (stream.get('service') or '') == (row.service or '')
                and normalize_scanner_name(row.scan_type) in keys.get(stream.get('scan_tool_id'), ()))

    names = dict(session.query(ApiToken.id, ApiToken.name).filter(
        ApiToken.id.in_({r.api_token_id for r in rows if r.api_token_id is not None})).all())
    other = {}
    for row in rows:
        stream = next((c for c in coverage[:shown] if matches(c, row)), None)
        if stream is not None:
            summary = stream.setdefault('rejections', {'count': 0, 'last': _status_code(row),
                                                       'last_at': row.last_at, 'detail': row.detail})
            summary['count'] += row.occurrences
            continue
        key = (row.environment, row.test_title, row.service, row.scan_type)
        entry = other.setdefault(key, {
            'environment': row.environment, 'test_title': row.test_title, 'service': row.service,
            'scan_type': row.scan_type, 'count': 0, 'last': _status_code(row), 'last_at': row.last_at,
            'detail': row.detail, 'token_name': _token_label(row.api_token_id, row.api_token_prefix, names)})
        entry['count'] += row.occurrences
    return sorted(other.values(), key=lambda e: e['last_at'], reverse=True)


def new_rejections(session, *, since) -> list:
    """Refusal fingerprints first seen at or after `since` (the digest's "new"), newest first.

    A fingerprint that also has an older row is not new: the same CI job failing the same way every hour is
    reported once, the day it started. Rows of every project, and of none, are read: the digest goes to admins.
    """
    from models.dashboard import ApiToken, UploadRejection as R
    from models.native import NativeProject

    firsts = (session.query(R.fingerprint, func.sum(R.occurrences), func.max(R.last_at))
              .filter(R.http_status >= 400)       # CIH-01: a 200 warning row is no refusal
              .group_by(R.fingerprint).having(func.min(R.first_at) >= since).all())
    if not firsts:
        return []
    totals = {fp: (int(total or 0), last) for fp, total, last in firsts}
    latest = (session.query(R).filter(R.fingerprint.in_(list(totals)))
              .filter(R.http_status >= 400)
              .distinct(R.fingerprint).order_by(R.fingerprint, R.last_at.desc(), R.id.desc()).all())
    projects = dict(session.query(NativeProject.id, NativeProject.name).filter(
        NativeProject.id.in_({r.project_id for r in latest if r.project_id is not None})).all())
    names = dict(session.query(ApiToken.id, ApiToken.name).filter(
        ApiToken.id.in_({r.api_token_id for r in latest if r.api_token_id is not None})).all())
    out = [{
        'fingerprint': r.fingerprint, 'count': totals[r.fingerprint][0], 'last_at': totals[r.fingerprint][1],
        'last': _status_code(r), 'project_id': r.project_id,
        'project_name': projects.get(r.project_id) or r.project_name, 'environment': r.environment,
        'test_title': r.test_title, 'scan_type': r.scan_type, 'api_version': r.api_version, 'endpoint': r.endpoint,
        'token_name': _token_label(r.api_token_id, r.api_token_prefix, names),
    } for r in latest]
    return sorted(out, key=lambda e: e['last_at'], reverse=True)


# -- retention ------------------------------------------------------------------------------------------------------

def retention_days(settings=None) -> int:
    if settings is None:
        from services.settings_service import SettingsService
        settings = SettingsService()
    try:
        value = int(str(settings.get(RETENTION_SETTING, '') or DEFAULT_RETENTION_DAYS).strip())
    except (TypeError, ValueError):
        return DEFAULT_RETENTION_DAYS
    return value if value >= 1 else DEFAULT_RETENTION_DAYS


def run_daily(session, today=None) -> bool:
    """The daily upload-health job (app.py `stream_upload_health_job`). False when another worker has today.

    One `ScheduledJobClaim` per day (`upload_health_digest`, the atomic UPDATE/INSERT claim), then each
    part in its own `job_run` wrapping its whole body, so one failing in Job Health never hides the other:
    retention first, then the late-stream / refused-upload digest.
    """
    from datetime import date
    from services.job_health_service import job_run
    from services.vuln_intel_service import _claim_vuln_intel_daily_slot
    if not _claim_vuln_intel_daily_slot(session, today or date.today(), job_name=CLAIM_JOB_NAME):
        return False
    try:
        with job_run(PRUNE_JOB_NAME) as outcome:
            deleted = prune(session)
            outcome.report(succeeded=deleted)
            logger.info('[UPLOAD_REJECTION] pruned %d row(s)', deleted)
    except Exception:
        session.rollback()   # recorded as failed by job_run; the digest still runs
    with job_run(DIGEST_JOB_NAME) as outcome:
        from services.stream_cadence_service import upload_health_digest
        result = upload_health_digest(session)
        if result.get('reason') == 'send failed':
            outcome.report(failed=1)
        elif result.get('sent'):
            outcome.report(succeeded=1)
        else:
            outcome.report(skipped=1)
        logger.info('[UPLOAD_HEALTH] digest: %s', result)
    return True


def prune(session, *, days=None, now=None, batch=PRUNE_BATCH) -> int:
    """Delete rows last seen before the retention window, `batch` rows per transaction. Returns the count."""
    from models.dashboard import UploadRejection as R
    cutoff = (now or _now()) - timedelta(days=days if days is not None else retention_days())
    deleted = 0
    while True:
        ids = select(R.id).where(R.last_at < cutoff).limit(batch).scalar_subquery()
        n = session.query(R).filter(R.id.in_(ids)).delete(synchronize_session=False)
        session.commit()
        deleted += n
        if n < batch:
            return deleted
