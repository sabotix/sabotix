import secrets
import hashlib
import hmac
import logging
import threading
from datetime import datetime, timezone, timedelta
from models import db, ApiToken, ApiTokenScope
from services import demo_mode
from services.settings_service import SettingsService

logger = logging.getLogger(__name__)

#: API_KEY removal preparation: every request the shared API_KEY authenticates is logged as a warning and counted, and
#: an audit row (`legacy_api_key_used`) says so at most once an hour per process, with the count since the last row,
#: so the database shows whether any client still uses it. Tests turn the audit row off (conftest) and on where they
#: check it.
LEGACY_USE_AUDIT_ACTION = 'legacy_api_key_used'
LEGACY_USE_AUDIT_EVERY = timedelta(hours=1)
_RECORD_LEGACY_USE = True
_legacy_use_lock = threading.Lock()
_legacy_use = {'count': 0, 'since': None, 'last_row': None}

#: TOK-01 K6: what a request with the shared API_KEY gets for `scan` / `scan_logs` (403).
LEGACY_SCAN_REFUSAL = 'The shared API key cannot start scans or read scan logs; create a scoped API token.'

#: TOK-01 K5: the scopes a token may carry. `admin` is not one any more: it used to satisfy every check.
KNOWN_SCOPES = ('read', 'import', 'gate', 'scan', 'scan_logs')

#: TOK-01 K2: scopes a token has only for the projects in its `ApiTokenScope` rows; `all_projects` does not open
#: them. Recommended answer to K2 (the user's decision); an empty set would let an all-projects token scan anywhere.
PROJECT_SCOPED_ONLY = frozenset({'scan', 'scan_logs'})

#: TOK-01: why `import_scope_refusal` refuses an import. Not scoped: the project, or the portfolio a new project would
#: go into, is outside the token. Move: the token may import into the project, but the import would move it to a
#: portfolio the token may not create projects in (review fix, 2026-09-30).
IMPORT_NOT_SCOPED = 'not_scoped'
IMPORT_MOVE_REFUSED = 'move'
#: Move out: the token may import into the project and create projects in the destination, but its scope does not
#: cover the portfolio the project is in now, so it may not pull the project out of it (access review, 2026-10-18).
IMPORT_MOVE_OUT_REFUSED = 'move_out'


class UnknownScopeError(ValueError):
    """A token was asked for a scope outside KNOWN_SCOPES."""

    def __init__(self, unknown):
        self.unknown = tuple(unknown)
        super().__init__(f"Unknown token scope(s): {', '.join(self.unknown)}. "
                         f"Known scopes: {', '.join(KNOWN_SCOPES)}.")


def parse_scopes(scopes) -> list[str]:
    """`scopes` (comma-separated or a list) as known scope names in order, without repeats."""
    items = scopes.split(',') if isinstance(scopes, str) else list(scopes or [])
    names = []
    for item in items:
        name = (item or '').strip()
        if name and name not in names:
            names.append(name)
    unknown = [name for name in names if name not in KNOWN_SCOPES]
    if unknown:
        raise UnknownScopeError(unknown)
    return names

class LegacyTokenWrapper:
    """Virtual ApiToken representing the legacy shared API_KEY.

    TOK-01 K6 (user decision, 2026-09-30): read, import and gate on every project, nothing else -- it used to pass
    every scope check, scanning included. A scan needs a scoped token (LEGACY_SCAN_REFUSAL).
    """
    def __init__(self, key_type='API_KEY'):
        self.id = 0
        self.name = f"legacy-{key_type.lower()}"
        self.token_prefix = "legacy"
        self.scopes = "read,import,gate"
        self.is_active = True
        self.last_used_at = None
        self.created_at = None
        self.created_by_email = "system"
        self.revoked_at = None
        self.all_projects = True

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes.split(',')


def hash_token(raw_token: str) -> str:
    """Computes SHA-256 hash of a raw token string."""
    return hashlib.sha256(raw_token.strip().encode('utf-8')).hexdigest()


def generate_api_token(name: str, scopes: str = "read,import,gate", created_by_email: str = None, *,
                       all_projects: bool = False, project_ids=(), portfolio_ids=(),
                       commit: bool = True, expires_at=None, self_service: bool = False,
                       created_by_user_id=None) -> tuple[ApiToken, str]:
    """
    Generates a new API token.
    Returns (ApiToken instance, raw_plaintext_token).
    The raw_plaintext_token is shown ONCE to the creator and never saved in DB.

    TOK-01: a token acts on no project unless `all_projects` or a project/portfolio row says so. Raises
    UnknownScopeError for a scope outside KNOWN_SCOPES before anything is written.

    TOK-SELF-01: `expires_at` (aware or naive UTC; stored naive UTC) ends the token; `self_service` and
    `created_by_user_id` mark a token a po or a Project developer made, which `resolve_api_token` accepts only while
    that person keeps the access (`self_service_creator_allows`). The rules of who may make one are
    `services/self_service_token_service.py`'s, not this writer's.

    `commit=False` flushes only: the caller commits the token together with its audit row
    (`utils.audit.commit_audited_transaction`), so a credential is never created without its record.
    """
    scopes = ','.join(parse_scopes(scopes))
    raw_secret = secrets.token_hex(20)
    raw_token = f"sec_live_{raw_secret}"
    prefix = raw_token[:12]
    token_h = hash_token(raw_token)

    token = ApiToken(
        name=name.strip(),
        token_hash=token_h,
        token_prefix=prefix,
        scopes=scopes,
        is_active=True,
        created_by_email=created_by_email,
        all_projects=bool(all_projects),
        expires_at=naive_utc(expires_at),
        self_service=bool(self_service),
        created_by_user_id=created_by_user_id,
    )
    if demo_mode.owns_token(token):
        raise PermissionError('the shared account of a public demo has no API token')
    db.session.add(token)
    db.session.flush()
    for project_id in dict.fromkeys(project_ids or ()):
        db.session.add(ApiTokenScope(api_token_id=token.id, project_id=int(project_id),
                                     created_by_email=created_by_email))
    for portfolio_id in dict.fromkeys(portfolio_ids or ()):
        db.session.add(ApiTokenScope(api_token_id=token.id, portfolio_id=int(portfolio_id),
                                     created_by_email=created_by_email))
    if commit:
        db.session.commit()
    else:
        db.session.flush()
    return token, raw_token


def creation_audit_detail(name, scopes, *, all_projects, project_ids, portfolio_ids) -> str:
    """The audit text for a created token: the one place it is written (the API Tokens page and the CI integration
    wizard both call it, so a token's history reads the same wherever it was made). No token value is in it."""
    return (f"Created API token '{name}' with scopes '{scopes}'; all_projects={bool(all_projects)}, "
            f"project_ids={list(project_ids)}, portfolio_ids={list(portfolio_ids)}")


def naive_utc(moment):
    """`moment` as the naive UTC datetime the database stores (None stays None)."""
    if moment is None:
        return None
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment


def _utc_now_naive():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def unexpired_clause(now=None):
    """TOK-SELF-01: the SQL condition "this token has not expired" (no expiry, or one still ahead)."""
    return db.or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > (naive_utc(now) or _utc_now_naive()))


def is_expired(token, now=None) -> bool:
    """TOK-SELF-01: the token has an expiry and it has passed (the shared API_KEY never expires)."""
    expires = getattr(token, 'expires_at', None)
    return expires is not None and naive_utc(expires) <= (naive_utc(now) or _utc_now_naive())


def is_usable(token, now=None) -> bool:
    """Active and not expired: what the pages that list "the tokens that cover this" mean by a live token."""
    return bool(getattr(token, 'is_active', False)) and not is_expired(token, now)


#: TOK-SELF-01: the levels on a Project that let a person make (and keep using) a token for it.
SELF_SERVICE_PROJECT_LEVELS = ('developer', 'maintainer', 'owner')
#: The roles whose self-service tokens are never accepted (no grant counts for them).
_NO_GRANT_ROLES = ('deactivated', 'manager')
_STAFF_ROLES = ('admin', 'sec_admin')


def self_service_creator_allows(token) -> bool:
    """TOK-SELF-01: does the creator of self-service `token` still hold the access the token was made with? One
    SELECT, on every use (`resolve_api_token`).

    Every scope row of the token must still be covered: a Product (portfolio) row while the creator is a `po` with a
    grant on that Product (direct or through a team, any level); a Project row while the creator holds developer,
    maintainer or owner on that Project, by any of the four grant sources (`access_service`: the Project's direct and
    team grants, the Product's direct and team grants; the highest wins, so "some grant at developer or above" is the
    same answer). An admin or a security admin passes (they could make the token anyway). A deactivated account, the
    read-only manager, an account that is gone (`created_by_user_id` NULL) or a token without rows is refused, and so
    is a self-service token that somehow reads every project.
    """
    if token is None or not getattr(token, 'self_service', False):
        return True
    user_id = getattr(token, 'created_by_user_id', None)
    if not user_id or getattr(token, 'all_projects', False):
        return False
    from sqlalchemy import and_, exists, func, or_, select
    from models import User
    from models.native import (NativeProductMember, NativeProductTeam, NativeProject, NativeProjectMember,
                               NativeProjectTeam, NativeTeamMember)
    scope = ApiTokenScope
    levels = SELF_SERVICE_PROJECT_LEVELS

    def grant(*criteria):
        # Correlated to the outer row (the token's scope row and its creator), never a FROM of its own.
        return exists().where(*criteria).correlate(scope, User)

    def product_grant(portfolio_id):
        return or_(
            grant(NativeProductMember.product_type_id == portfolio_id,
                           NativeProductMember.user_id == User.id),
            grant(NativeProductTeam.product_type_id == portfolio_id,
                           NativeTeamMember.team_id == NativeProductTeam.team_id,
                           NativeTeamMember.user_id == User.id))

    def project_developer(project_id):
        return or_(
            grant(NativeProjectMember.product_id == project_id, NativeProjectMember.user_id == User.id,
                           NativeProjectMember.access_level.in_(levels)),
            grant(NativeProjectTeam.product_id == project_id,
                           NativeTeamMember.team_id == NativeProjectTeam.team_id,
                           NativeTeamMember.user_id == User.id, NativeProjectTeam.access_level.in_(levels)),
            grant(NativeProject.id == project_id,
                           NativeProductMember.product_type_id == NativeProject.prod_type_id,
                           NativeProductMember.user_id == User.id, NativeProductMember.access_level.in_(levels)),
            grant(NativeProject.id == project_id,
                           NativeProductTeam.product_type_id == NativeProject.prod_type_id,
                           NativeTeamMember.team_id == NativeProductTeam.team_id,
                           NativeTeamMember.user_id == User.id, NativeProductTeam.access_level.in_(levels)))

    covered = or_(
        User.role.in_(_STAFF_ROLES),
        and_(scope.portfolio_id.isnot(None), User.role == 'po', product_grant(scope.portfolio_id)),
        and_(scope.project_id.isnot(None), project_developer(scope.project_id)))
    statement = (select(func.count(), func.count().filter(covered))
                 .select_from(scope).join(User, User.id == user_id)
                 .where(scope.api_token_id == token.id, User.role.notin_(_NO_GRANT_ROLES)))
    total, ok = db.session.execute(statement).one()
    return total > 0 and total == ok


#: TOK-SELF-01: a refusal because the creator lost access is logged and audited at most once an hour per token in a
#: process, so a pipeline retrying every few seconds does not fill the audit log.
LOST_ACCESS_AUDIT_ACTION = 'api_token_refused_creator_access'
LOST_ACCESS_AUDIT_EVERY = timedelta(hours=1)
_lost_access_lock = threading.Lock()
_lost_access_last = {}


def _note_lost_access_refusal(token, now=None):
    now = now or datetime.now(timezone.utc)
    with _lost_access_lock:
        last = _lost_access_last.get(token.id)
        if last is not None and now - last < LOST_ACCESS_AUDIT_EVERY:
            return
        _lost_access_last[token.id] = now
    logger.warning('API token #%s (%s) refused: its creator no longer holds the access it was made with.',
                   token.id, token.token_prefix)
    try:
        from utils.audit import log_action, system_actor
        log_action(LOST_ACCESS_AUDIT_ACTION, target_type='api_token', target_id=str(token.id),
                   detail=(f"Refused API token #{token.id} '{token.name}': its creator no longer holds the access it "
                           f"was made with (repeats within the hour are not recorded)."),
                   actor=system_actor('api_token_auth'))
    except Exception as exc:  # best effort: the refusal itself stands
        logger.warning('Could not record the API token refusal: %s', type(exc).__name__)


def resolve_api_token(raw_token: str) -> ApiToken | LegacyTokenWrapper | None:
    """
    Resolves a raw API token string to an active ApiToken or LegacyTokenWrapper.
    """
    if not raw_token:
        return None

    raw_token = raw_token.strip()
    target_hash = hash_token(raw_token)

    # 1. Search active DB tokens. TOK-SELF-01: an expired token is not found, exactly like a revoked one, and a
    # self-service token whose creator lost the access it was made with is refused here, on every use.
    token = (db.session.query(ApiToken)
             .filter(ApiToken.token_hash == target_hash, ApiToken.is_active.is_(True), unexpired_clause())
             .first())
    if token:
        if hmac.compare_digest(token.token_hash, target_hash):
            if demo_mode.owns_token(token):     # SITE-01: the shared account of a public demo has no token
                return None
            if token.self_service and not self_service_creator_allows(token):
                _note_lost_access_refusal(token)
                return None
            now = datetime.now(timezone.utc)
            # Throttle last_used_at update to once per minute per token
            if not token.last_used_at or (now - token.last_used_at.replace(tzinfo=timezone.utc if token.last_used_at.tzinfo is None else None)) > timedelta(minutes=1):
                try:
                    token.last_used_at = now
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    logger.warning(f"Failed to update last_used_at for token #{token.id}: {e}")
            return token

    # 2. Legacy shared key fallback (API_KEY setting)
    legacy_api_key = SettingsService().get('API_KEY')

    # Bytes, not str: compare_digest raises TypeError on a str holding a non-ASCII character, and a header may.
    if legacy_api_key and hmac.compare_digest(raw_token.encode('utf-8'), legacy_api_key.encode('utf-8')):
        token = LegacyTokenWrapper(key_type='API_KEY')
        _note_legacy_use(token)
        return token

    return None


def _request_path():
    """The request's path without its query string and with unprintable characters as `?`, or '' outside a request (never
    a header or a token)."""
    try:
        from flask import has_request_context, request
        # Werkzeug decodes %0A and %0D: a path must not start a new log line or bend the audit text.
        return ''.join(ch if ch.isprintable() else '?' for ch in request.path) if has_request_context() else ''
    except Exception:
        return ''


def _note_legacy_use(token, now=None):
    """Log one request the shared API_KEY authenticated, count it, and write the hourly audit row when it is due."""
    now = now or datetime.now(timezone.utc)
    path = _request_path()
    logger.warning("[DEPRECATION] Request authenticated with the shared API_KEY (%s); it will be removed. "
                   "Use a per-client API token.", path or 'no request')
    with _legacy_use_lock:
        _legacy_use['count'] += 1
        _legacy_use['since'] = _legacy_use['since'] or now
        due = _legacy_use['last_row'] is None or now - _legacy_use['last_row'] >= LEGACY_USE_AUDIT_EVERY
        if not (due and _RECORD_LEGACY_USE):
            return
        count, since = _legacy_use['count'], _legacy_use['since']
        _legacy_use.update(count=0, since=None, last_row=now)
    try:
        from utils.audit import api_token_actor, log_action
        log_action(LEGACY_USE_AUDIT_ACTION, target_type='api_key', target_id='API_KEY',
                   detail=(f'The shared API_KEY authenticated {count} request(s) in this process since '
                           f'{since:%Y-%m-%d %H:%M} UTC; the latest was {path or "outside a request"}.'),
                   actor=api_token_actor(token))
    except Exception as exc:  # the request goes on; the next due row reports the count again
        logger.warning('Could not record the shared API_KEY use: %s', exc)
        with _legacy_use_lock:
            _legacy_use['count'] += count
            _legacy_use['since'] = since
            _legacy_use['last_row'] = None


def _is_legacy(token) -> bool:
    """The shared API_KEY, told apart by type. Never by name: an admin may call a real ApiToken "legacy-ci", and the
    old `name.startswith('legacy-')` test gave such a token every project and ignored its rows (TOK-01 review)."""
    return isinstance(token, LegacyTokenWrapper)


def token_has_scope(token, scope: str) -> bool:
    """Checks if a token (ApiToken or LegacyTokenWrapper) possesses a specific scope.

    TOK-01 K5: `admin` is no longer a super-scope. K6: the shared API_KEY has only its own read,import,gate.
    """
    if not token:
        return False
    scopes_list = [s.strip() for s in (token.scopes or '').split(',') if s.strip()]
    return scope in scopes_list


def _scope_rows(token):
    """(project ids, portfolio ids) of the token's ApiTokenScope rows."""
    rows = db.session.query(ApiTokenScope.project_id, ApiTokenScope.portfolio_id).filter(
        ApiTokenScope.api_token_id == token.id).all()
    return ({p for p, _ in rows if p is not None}, {q for _, q in rows if q is not None})


def project_scope_missing(token, scope: str) -> bool:
    """True when `scope` is one only rows open (PROJECT_SCOPED_ONLY) and the token has no row at all: the caller
    answers 403 with the reason instead of pretending every project is missing."""
    if not token or _is_legacy(token) or scope not in PROJECT_SCOPED_ONLY:
        return False
    projects, portfolios = _scope_rows(token)
    return not projects and not portfolios


def token_allows_project(token, project_id, scope: str) -> bool:
    """The one TOK-01 decision: may `token` use `scope` on project `project_id` (NativeProject.id)?

    A project row, or a row for the project's portfolio, opens it; `all_projects` opens it for every scope outside
    PROJECT_SCOPED_ONLY. The shared API_KEY: every project, read/import/gate only (K6). Checking that the token has `scope` at all
    is `require_token`'s job; this answers only "which projects".

    `project_id=None` is a resource with no project (a scan job whose environment has none): an all-projects token
    passes, as the shared key does; rows name projects, so a row token does not.
    """
    if not token:
        return False
    if _is_legacy(token):
        return scope not in PROJECT_SCOPED_ONLY           # K6: every project, never for scanning
    if getattr(token, 'all_projects', False) and scope not in PROJECT_SCOPED_ONLY:
        return True
    if project_id is None:
        return False
    projects, portfolios = _scope_rows(token)
    if project_id in projects:
        return True
    if not portfolios:
        return False
    from models.native import NativeProject
    project = db.session.get(NativeProject, project_id)
    return project is not None and project.prod_type_id in portfolios


def allowed_project_ids(token, scope: str = 'read'):
    """TOK-01 part 2: the projects a list endpoint may return for `token`, for a query's `IN`.

    None means no restriction: no token (a signed-in session on v1), or an all-projects token (the shared API_KEY
    is one, K6) for a scope outside PROJECT_SCOPED_ONLY. Otherwise the ids its project rows name plus every
    project now in its portfolios, computed per request, so a project created in a portfolio later is included.
    An empty set means "nothing", never "no restriction".
    """
    if token is None:
        return None
    if getattr(token, 'all_projects', False) and scope not in PROJECT_SCOPED_ONLY:
        return None                                        # the shared API_KEY (K6) is an all-projects token
    projects, portfolios = _scope_rows(token)
    ids = set(projects)
    if portfolios:
        from models.native import NativeProject
        ids |= {pid for (pid,) in db.session.query(NativeProject.id).filter(
            NativeProject.prod_type_id.in_(portfolios)).all()}
    return ids


def token_allows_new_project(token, portfolio_id, scope: str) -> bool:
    """May `token` create a project in portfolio `portfolio_id` (None: a portfolio that does not exist yet)? Only
    `all_projects` (outside PROJECT_SCOPED_ONLY) or a row for that portfolio; a project row never does."""
    if not token:
        return False
    if _is_legacy(token):
        return scope not in PROJECT_SCOPED_ONLY
    if getattr(token, 'all_projects', False) and scope not in PROJECT_SCOPED_ONLY:
        return True
    if portfolio_id is None:
        return False
    return portfolio_id in _scope_rows(token)[1]


def import_scope_refusal(session, token, project_name, portfolio_name, *, moves_projects=True):
    """Why `token` may not import into `project_name` sent with `portfolio_name`, or None when it may.

    The names are resolved by the import's own read-only lookup (`import_service.find_named_target`), exactly as
    sent: `ProjectPolicyService.resolve_project_target` trims them and v2 does not, so a check built on it judged
    'contoso' where the import created and used ' contoso'.
    - A project that does not exist is a new project: IMPORT_NOT_SCOPED unless the token may create one in the
      named portfolio (`token_allows_new_project`; a portfolio that does not exist yet is None).
    - An existing project outside the token: IMPORT_NOT_SCOPED.
    - v2 moves an existing project to the portfolio it is sent with (ImportService._resolve_by_name). That changes
      who sees the project, so it needs the destination too: IMPORT_MOVE_REFUSED unless the token may create a
      project there, and the portfolio the project is leaving too: IMPORT_MOVE_OUT_REFUSED unless the token has a row
      for that portfolio (a row for the project alone does not). A project in no portfolio has nothing to leave, so
      the destination alone decides. None when no portfolio or the current one is sent. v3 never moves a project
      (it answers 409) and passes `moves_projects=False`. All-projects tokens and the shared key pass as before.
    """
    if _is_legacy(token):
        return None
    from services.import_service import find_named_target
    named = find_named_target(session, project_name, portfolio_name)
    destination = named.portfolio.id if named.portfolio is not None else None
    if named.project is None:
        return None if token_allows_new_project(token, destination, 'import') else IMPORT_NOT_SCOPED
    if not token_allows_project(token, named.project.id, 'import'):
        return IMPORT_NOT_SCOPED
    if moves_projects and named.moves_project and not token_allows_new_project(token, destination, 'import'):
        return IMPORT_MOVE_REFUSED
    if (moves_projects and named.moves_project and named.project.prod_type_id is not None
            and not token_allows_new_project(token, named.project.prod_type_id, 'import')):
        return IMPORT_MOVE_OUT_REFUSED
    return None


def token_allows_import(session, token, project_name, portfolio_name, *, moves_projects=True) -> bool:
    """May `token` import into `project_name` sent with `portfolio_name`? (`import_scope_refusal` is None.)"""
    return import_scope_refusal(session, token, project_name, portfolio_name, moves_projects=moves_projects) is None


def stage_revoke_api_token(token_id: int, now=None) -> bool:
    """Marks one active token revoked in the caller's transaction, without committing, and says whether this call did.

    A conditional UPDATE (`WHERE id = :id AND is_active`) decides it, not a read: when two administrators revoke the
    same token at once, the second statement waits for the first's commit, matches no row and returns False, so only
    the call that really revoked the token goes on to write its audit row.
    """
    from sqlalchemy import update
    result = db.session.execute(
        update(ApiToken)
        .where(ApiToken.id == token_id, ApiToken.is_active.is_(True))
        .values(is_active=False, revoked_at=now or datetime.now(timezone.utc))
        .execution_options(synchronize_session='fetch'))
    return result.rowcount == 1


def revoke_api_token(token_id: int) -> bool:
    """Revokes an API token by ID and commits, without an audit row (the admin page audits through
    `stage_revoke_api_token` and `commit_audited_transaction` instead)."""
    if not stage_revoke_api_token(token_id):
        return False
    db.session.commit()
    return True


#: The role a person has once an administrator has switched their account off (routes/config.py `update_role`).
DEACTIVATED_ROLE = 'deactivated'


def _email_key(email) -> str:
    return (email or '').strip().lower()


def active_tokens_of_deactivated_creators() -> list[tuple]:
    """Deactivated people who created active API tokens: `[(user, [token, ...]), ...]`, people by name, tokens by
    creation date. Nothing is changed.

    A token is not tied to a person. It stores `created_by_email` and nothing else (no user id), so the link is the
    e-mail address compared case-insensitively. The limit: when a person's e-mail address changes (Keycloak, or an
    administrator re-creating the account) their older tokens no longer match them and are not listed here; the API
    Tokens page still shows them under "Created By". The database allows one account per address whatever its case
    (`uq_dashboard_user_email_lower`), so the match cannot reach a live person's tokens.
    """
    from models import User
    deactivated = (db.session.query(User).filter(User.role == DEACTIVATED_ROLE)
                   .order_by(User.name.asc(), User.email.asc()).all())
    if not deactivated:
        return []
    by_email = {}
    for user in deactivated:
        key = _email_key(user.email)
        if key:
            by_email.setdefault(key, user)
    if not by_email:
        return []
    creator = db.func.lower(db.func.trim(ApiToken.created_by_email))
    tokens = (db.session.query(ApiToken)
              .filter(ApiToken.is_active.is_(True), creator.in_(list(by_email)))
              .order_by(ApiToken.created_at.asc(), ApiToken.id.asc()).all())
    grouped = {}
    for token in tokens:
        grouped.setdefault(_email_key(token.created_by_email), []).append(token)
    return [(user, grouped[key]) for key, user in by_email.items() if key in grouped]


def active_tokens_of_deactivated_creator(user) -> list[ApiToken]:
    """The active tokens `active_tokens_of_deactivated_creators` lists for `user`; empty when `user` is not
    deactivated or is not the account that owns the address."""
    for owner, tokens in active_tokens_of_deactivated_creators():
        if owner.id == user.id:
            return tokens
    return []


def creator_deactivated_token_ids() -> set[int]:
    """The ids of the active tokens whose creator is deactivated (the badge on the API Tokens page)."""
    return {t.id for _owner, tokens in active_tokens_of_deactivated_creators() for t in tokens}


def revoke_tokens_of_deactivated_creator(user, actor) -> int:
    """Revokes every active token `user` (a deactivated person) created, and returns how many.

    The tokens and their audit rows (one `revoke_api_token` row each, naming the actor) commit together; an audit
    failure rolls the revocations back and the exception propagates (a decision and its audit row are one fact).
    Revokes nothing for a person who is not deactivated. The SIEM is told after the commit.

    Each token is revoked by a conditional UPDATE and gets an audit row only when that statement changed it, so two
    administrators pressing the button at once write one row per token between them, and the count returned is the
    number this call revoked.
    """
    from utils.audit import forward_audit, log_action
    tokens = active_tokens_of_deactivated_creator(user)
    if not tokens:
        return 0
    now = datetime.now(timezone.utc)
    entries = []
    try:
        for token in tokens:
            if not stage_revoke_api_token(token.id, now):
                continue
            entries.append(log_action(
                'revoke_api_token', target_type='api_token', target_id=str(token.id),
                detail=f"Revoked API token #{token.id} '{token.name}': its creator is deactivated",
                session=db.session, commit=False, actor=actor))
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    for entry in entries:
        forward_audit(entry)
    return len(entries)


def list_api_tokens() -> list[ApiToken]:
    """Returns all API tokens ordered by creation date descending."""
    return db.session.query(ApiToken).order_by(ApiToken.created_at.desc()).all()


def my_tokens_context(user):
    """TOK-SELF-01: what the "My API tokens" section (templates/partials/my_tokens.html) draws for `user`, or None
    when the section must not show. The rules are `self_service_token_service.my_tokens_context`'s."""
    from services.self_service_token_service import my_tokens_context as context
    return context(user)


def token_scope_summaries(tokens) -> dict:
    """TOK-01: token id -> {'all_projects', 'projects', 'portfolios', 'scanning_without_projects'} for the token page,
    names sorted; one query for the rows and one each for the names."""
    from models.native import NativeProduct, NativeProject
    ids = [t.id for t in tokens]
    rows = (db.session.query(ApiTokenScope).filter(ApiTokenScope.api_token_id.in_(ids)).all() if ids else [])
    project_names = dict(db.session.query(NativeProject.id, NativeProject.name).filter(
        NativeProject.id.in_({r.project_id for r in rows if r.project_id})).all()) if rows else {}
    portfolio_names = dict(db.session.query(NativeProduct.id, NativeProduct.name).filter(
        NativeProduct.id.in_({r.portfolio_id for r in rows if r.portfolio_id})).all()) if rows else {}
    out = {}
    for token in tokens:
        mine = [r for r in rows if r.api_token_id == token.id]
        scopes = {s.strip() for s in (token.scopes or '').split(',') if s.strip()}
        out[token.id] = {
            'all_projects': bool(token.all_projects),
            'projects': sorted(project_names.get(r.project_id, f'#{r.project_id}') for r in mine if r.project_id),
            'portfolios': sorted(portfolio_names.get(r.portfolio_id, f'#{r.portfolio_id}')
                                 for r in mine if r.portfolio_id),
            'scanning_without_projects': bool(scopes & PROJECT_SCOPED_ONLY) and not mine,
        }
    return out


def v2_import_usage(days: int = 30) -> list[dict]:
    """Who still imports through API v2, per token, over the last `days` days (IAV-04).

    Read from `n_test_import` (`import_channel='api_v2'`), which every import
    already records; no separate counter exists or is needed. The legacy shared
    key has no token id and is reported under its prefix.
    """
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeProject, NativeTest, NativeTestImport
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    rows = (db.session.query(NativeTestImport.api_token_id, NativeTestImport.api_token_prefix,
                             func.count(NativeTestImport.id), func.max(NativeTestImport.id))
            .filter(NativeTestImport.import_channel == 'api_v2', NativeTestImport.created >= cutoff,
                    NativeTestImport.is_scan())   # a DAST-02 twin row copies the channel, not the token
            .group_by(NativeTestImport.api_token_id, NativeTestImport.api_token_prefix)
            .order_by(func.max(NativeTestImport.id).desc())
            .all())
    usage = []
    for token_id, prefix, count, last_import_id in rows:
        token = db.session.get(ApiToken, token_id) if token_id else None
        last = (db.session.query(NativeTestImport.created, NativeProject.name, NativeEnvironment.name)
                .join(NativeTest, NativeTestImport.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                .filter(NativeTestImport.id == last_import_id).first())
        usage.append({
            'token_name': token.name if token else ('Legacy shared API key' if prefix == 'legacy' else 'Unknown token'),
            'token_prefix': prefix,
            'imports': int(count),
            'last_import_at': last[0] if last else None,
            'last_project': last[1] if last else None,
            'last_environment': last[2] if last else None,
        })
    return usage
