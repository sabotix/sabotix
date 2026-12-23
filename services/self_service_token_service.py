"""TOK-SELF-01: self-service API tokens (owner decision 2026-10-25, internal plan TOK-SELF-01).

Behind the switch `SELF_SERVICE_TOKENS_ENABLED` (off by default; admin-only on the API tokens page). Off, tokens are
made by admin and sec_admin only, as before. On:

- a `po` makes a token for a Product (portfolio) it holds a grant on (direct or through a team, any level:
  `access_service.get_user_portfolio_access_map`); the token gets a Product row, which covers the Product's projects,
  later ones included;
- a person with developer, maintainer or owner on a Project (`access_service.project_scope_at_level`) makes a token
  for that Project only (a Project row: no new projects, no moves; TOK-01's row rules already say so);
- the read-only manager and a deactivated account never; admin and sec_admin keep the API tokens page.

A self-service token carries only `read`, `import`, `gate`, `scan` (never `scan_logs`, never all projects), always
expires, at most `MAX_DAYS` days after it is made, and a person holds at most `MAX_ACTIVE` active (not revoked, not
expired) self-service tokens. It is accepted only while its creator keeps the access it was made with:
`api_token_service.self_service_creator_allows`, one SELECT on every use.

The daily job `run_expiry_notices` mails a token's creator 14 days and 1 day before it expires (every token with an
expiry, an administrator's too), each once: `api_token.expiry_notice_days` is set by a conditional UPDATE before the
mail goes, and the day is claimed first (`claim_date`).
"""
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask_babel import gettext

from models import ApiToken, db

logger = logging.getLogger(__name__)

SWITCH = 'SELF_SERVICE_TOKENS_ENABLED'
#: The scopes a self-service token may carry, in the form's order.
SCOPES = ('read', 'import', 'gate', 'scan')
#: The longest life a self-service token may have, and the choices the forms offer.
MAX_DAYS = 365
EXPIRY_CHOICES = (30, 90, 180, 365)
DEFAULT_EXPIRY_DAYS = 90
#: Active self-service tokens one person may hold.
MAX_ACTIVE = 5
#: Days before the expiry on which the creator gets a notice, largest first.
NOTICE_DAYS = (14, 1)

STAFF_ROLES = ('admin', 'sec_admin')
#: The roles that may make a self-service token at all (a po also for its Projects at developer level and above).
SELF_SERVICE_ROLES = ('po', 'user')

JOB_NAME = 'api_token_expiry_notice'


class SelfServiceRefusal(Exception):
    """A refusal written for the person (already translated). `status` is the HTTP status a route answers with."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status


@dataclass(frozen=True)
class IssuedToken:
    """A self-service token just made. `raw` is the only copy of its value: shown in that one response, kept nowhere,
    left out of `repr` so no log line can print it. `project_name` is set for a Project token, '' for a Product one."""
    token: object
    raw: str = field(repr=False)
    project_name: str = ''
    product_name: str = ''

    @property
    def name(self) -> str:
        return self.token.name


def enabled() -> bool:
    from services.settings_service import SettingsService
    return SettingsService().get_bool(SWITCH, False)


def is_staff(user) -> bool:
    return getattr(user, 'role', None) in STAFF_ROLES


def _authenticated(user) -> bool:
    return bool(user is not None and getattr(user, 'is_authenticated', False))


def product_choices(user) -> list:
    """[(id, name)] of the Products `user` may make a token for: a po's granted Products, by name."""
    if not _authenticated(user) or getattr(user, 'role', None) != 'po':
        return []
    from models.native import NativeProduct
    from services.access_service import get_user_portfolio_access_map
    ids = list(get_user_portfolio_access_map(user))
    if not ids:
        return []
    return [tuple(row) for row in db.session.query(NativeProduct.id, NativeProduct.name)
            .filter(NativeProduct.id.in_(ids)).order_by(NativeProduct.name, NativeProduct.id).all()]


def project_choices(user) -> list:
    """[(id, name)] of the Projects `user` may make a token for: developer, maintainer or owner, by name."""
    if not _authenticated(user) or getattr(user, 'role', None) not in SELF_SERVICE_ROLES:
        return []
    from models.native import NativeProject
    from services.access_service import project_scope_at_level
    ids = project_scope_at_level(user, 'developer') or []
    if not ids:
        return []
    return [tuple(row) for row in db.session.query(NativeProject.id, NativeProject.name)
            .filter(NativeProject.id.in_(ids)).order_by(NativeProject.name, NativeProject.id).all()]


def may_self_serve(user) -> bool:
    """The switch is on and `user` (not admin or sec_admin) has at least one Product or Project to make a token for."""
    if is_staff(user) or getattr(user, 'role', None) not in SELF_SERVICE_ROLES or not enabled():
        return False
    return bool(product_choices(user) or project_choices(user))


def _owned(query, user):
    return query.filter(ApiToken.self_service.is_(True), ApiToken.created_by_user_id == user.id)


def active_count(session, user) -> int:
    from services.api_token_service import unexpired_clause
    return _owned(session.query(ApiToken.id), user).filter(ApiToken.is_active.is_(True), unexpired_clause()).count()


def parse_scopes(values) -> list:
    """The chosen scopes in SCOPES order; refuses an empty choice and anything outside SCOPES."""
    chosen = [str(v or '').strip() for v in (values or []) if str(v or '').strip()]
    unknown = [v for v in chosen if v not in SCOPES]
    if unknown:
        raise SelfServiceRefusal(gettext('A token you create yourself may carry only these scopes: %(scopes)s.',
                                         scopes=', '.join(SCOPES)))
    if not chosen:
        raise SelfServiceRefusal(gettext('Choose at least one scope.'))
    return [s for s in SCOPES if s in chosen]


def parse_expiry_days(value) -> int:
    """A whole number of days from 1 to MAX_DAYS; refuses a missing value and anything else."""
    text = str(value or '').strip()
    if not text:
        raise SelfServiceRefusal(gettext('Choose when the token expires.'))
    if not (text.isascii() and text.isdigit()) or not 1 <= int(text) <= MAX_DAYS:
        raise SelfServiceRefusal(gettext('A token you create yourself expires after at most %(days)s days.',
                                         days=MAX_DAYS))
    return int(text)


def _int_or_none(value):
    text = str(value or '').strip()
    return int(text) if text.isascii() and text.isdigit() else None


def check_target(user, *, portfolio_id=None, project_id=None):
    """('portfolio', NativeProduct) or ('project', NativeProject) when `user` may make a token for it; refuses
    otherwise, with the same words whether the target exists or not."""
    from models.native import NativeProduct, NativeProject
    not_yours = SelfServiceRefusal(gettext('You may not create a token for that Product or Project.'), 403)
    if (portfolio_id is None) == (project_id is None):
        raise SelfServiceRefusal(gettext('Choose one Product or one Project.'))
    if portfolio_id is not None:
        if portfolio_id not in {pid for pid, _name in product_choices(user)}:
            raise not_yours
        return 'portfolio', db.session.get(NativeProduct, portfolio_id)
    if project_id not in {pid for pid, _name in project_choices(user)}:
        raise not_yours
    return 'project', db.session.get(NativeProject, project_id)


def wizard_target(user, product_id, project_id):
    """The CI wizard's narrowest row for a self-service token (TOK-SELF-01, the wizard's K8 rule): the Project when it
    exists and `user` is developer or above on it, else the Product when `user` is a po with a grant on it; None when
    neither (the wizard then says why instead of offering the form)."""
    if project_id is not None and project_id in {pid for pid, _name in project_choices(user)}:
        return 'project', project_id
    if product_id is not None and product_id in {pid for pid, _name in product_choices(user)}:
        return 'portfolio', product_id
    return None


def _check_name(session, name):
    from services import name_safety
    limit = ApiToken.__table__.c.name.type.length
    name = str(name or '').strip()
    if not name:
        raise SelfServiceRefusal(gettext('Token name is required.'))
    if len(name) > limit:
        raise SelfServiceRefusal(gettext('A token name may have at most %(max)s characters.', max=limit))
    if name_safety.problem(name) is not None:
        raise SelfServiceRefusal(gettext('A token name may not hold a control character, an invisible character or '
                                         'the shape of a secret.'))
    if session.query(ApiToken.id).filter(ApiToken.name == name).first() is not None:
        raise SelfServiceRefusal(gettext('A token named %(name)s already exists. Choose another name.', name=name))
    return name


def create(session, user, *, name, scopes, expiry_days, portfolio_id=None, project_id=None, now=None) -> IssuedToken:
    """Make a self-service token for `user` and commit it with its audit row (`create_api_token`, the same text as the
    other writers, plus "self-service" and the expiry). Raises `SelfServiceRefusal` for every rule above.

    The person's row is locked (`FOR NO KEY UPDATE`) before the active tokens are counted, so two requests at once
    cannot both make the fifth. `session` is `db.session` (the TOK-01 writer uses it)."""
    from sqlalchemy.exc import IntegrityError
    from models import User
    from services.api_token_service import creation_audit_detail, generate_api_token
    from utils.audit import commit_audited_transaction, human_actor
    if not enabled():
        raise SelfServiceRefusal(gettext('Only an admin or a security admin creates API tokens.'), 403)
    if is_staff(user) or getattr(user, 'role', None) not in SELF_SERVICE_ROLES:
        raise SelfServiceRefusal(gettext('You may not create a token for that Product or Project.'), 403)
    scope_list = parse_scopes(scopes)
    days = parse_expiry_days(expiry_days)
    kind, target = check_target(user, portfolio_id=portfolio_id, project_id=project_id)
    if target is None:
        raise SelfServiceRefusal(gettext('You may not create a token for that Product or Project.'), 403)
    name = _check_name(session, name)
    session.query(User.id).filter(User.id == user.id).with_for_update(key_share=True).first()
    if active_count(session, user) >= MAX_ACTIVE:
        session.rollback()
        raise SelfServiceRefusal(gettext('You already have %(max)s active tokens. Revoke one under My API tokens '
                                         'before you create another.', max=MAX_ACTIVE), 409)
    moment = now or datetime.now(timezone.utc)
    expires_at = moment + timedelta(days=days)
    project_ids = (target.id,) if kind == 'project' else ()
    portfolio_ids = (target.id,) if kind == 'portfolio' else ()
    scopes_text = ','.join(scope_list)
    try:
        token, raw = generate_api_token(name=name, scopes=scopes_text, created_by_email=user.email,
                                        all_projects=False, project_ids=project_ids, portfolio_ids=portfolio_ids,
                                        commit=False, expires_at=expires_at, self_service=True,
                                        created_by_user_id=user.id)
        detail = creation_audit_detail(token.name, scopes_text, all_projects=False, project_ids=project_ids,
                                       portfolio_ids=portfolio_ids)
        commit_audited_transaction('create_api_token', target_type='api_token', target_id=str(token.id),
                                   detail=f"{detail}; self-service, expires {expires_at:%Y-%m-%d %H:%M} UTC",
                                   session=session, actor=human_actor(user))
    except IntegrityError as exc:
        session.rollback()
        if getattr(getattr(exc, 'orig', None), 'pgcode', None) != '23505':
            raise
        raise SelfServiceRefusal(gettext('A token named %(name)s already exists. Choose another name.',
                                         name=name)) from exc
    if kind == 'project':
        from models.native import NativeProduct
        product = session.get(NativeProduct, target.prod_type_id) if target.prod_type_id else None
        return IssuedToken(token=token, raw=raw, project_name=target.name,
                           product_name=product.name if product is not None else '')
    return IssuedToken(token=token, raw=raw, product_name=target.name)


def my_tokens(session, user) -> list:
    """The self-service tokens `user` made, newest first (revoked and expired ones too, marked by the page)."""
    if not _authenticated(user):
        return []
    return (_owned(session.query(ApiToken), user)
            .order_by(ApiToken.created_at.desc(), ApiToken.id.desc()).all())


def revoke_own(session, user, token_id) -> bool:
    """Revoke one of `user`'s own self-service tokens with its audit row; False when it is not theirs or is already
    revoked (the same answer either way). Works with the switch off too: taking a credential back is always allowed."""
    from services.api_token_service import stage_revoke_api_token
    from utils.audit import commit_audited_transaction, human_actor
    token_id = _int_or_none(token_id)
    if token_id is None or not _authenticated(user):
        return False
    owned = _owned(session.query(ApiToken.id), user).filter(ApiToken.id == token_id).first()
    if owned is None:
        return False
    try:
        if not stage_revoke_api_token(token_id):
            session.rollback()
            return False
        commit_audited_transaction('revoke_api_token', target_type='api_token', target_id=str(token_id),
                                   detail=f"Revoked API token #{token_id}: its creator revoked it (self-service)",
                                   session=session, actor=human_actor(user))
    except Exception:
        session.rollback()
        raise
    return True


def my_tokens_context(user) -> dict | None:
    """What the "My API tokens" section (templates/partials/my_tokens.html) draws, or None when it is not shown.

    Shown while the switch is on to a person who may make a token (a po with a Product grant, or developer and above
    on a Project), and to admin and sec_admin (a link to the API tokens page). Shown also, switch on or off, to a person
    who still holds an active self-service token, so they can revoke it. Self-contained, so the section can move to
    another page with its partial."""
    if not _authenticated(user):
        return None
    from services.api_token_service import is_usable, token_scope_summaries
    staff = is_staff(user)
    switch = enabled()
    tokens = [] if staff else my_tokens(db.session, user)
    products = product_choices(user) if switch and not staff else []
    projects = project_choices(user) if switch and not staff else []
    may_create = bool(products or projects)
    has_live = any(is_usable(t) for t in tokens)
    if not ((switch and (staff or may_create)) or has_live):
        return None
    return {
        'staff': staff, 'switch': switch, 'may_create': may_create, 'products': products, 'projects': projects,
        'tokens': tokens, 'summaries': token_scope_summaries(tokens), 'usable': {t.id for t in tokens if is_usable(t)},
        'active': sum(1 for t in tokens if is_usable(t)), 'max_active': MAX_ACTIVE, 'scopes': SCOPES,
        'expiry_choices': EXPIRY_CHOICES, 'default_expiry': DEFAULT_EXPIRY_DAYS,
    }


# -- the expiry notices (daily job) ------------------------------------------------------------------------------------

#: What `run_expiry_notices` returns besides the counts.
CLAIMED_ELSEWHERE = 'claimed_elsewhere'


def _due_notice(expires_at, now):
    """The notice due for a token expiring at `expires_at` (naive UTC): 1 within a day, 14 within 14 days, else None."""
    left = expires_at - now
    if left <= timedelta(0):
        return None
    for days in sorted(NOTICE_DAYS):
        if left <= timedelta(days=days):
            return days
    return None


def _recipient(session, token):
    """The creator's address: their account's when it is known, else the address stored on the token."""
    from models import User
    if token.created_by_user_id:
        email = session.query(User.email).filter(User.id == token.created_by_user_id).scalar()
        if email and email.strip():
            return email.strip()
    return (token.created_by_email or '').strip() or None


def run_expiry_notices(session, *, today=None, now=None, send=None):
    """One run of `api_token_expiry_notice_job`: claim the day, then for each live token whose 14-day or 1-day notice is
    due and not yet sent, mark it sent (a conditional UPDATE: only one worker or run wins it), commit, and mail the
    creator. A failed mail puts the mark back, so the next day's run tries again. Returns CLAIMED_ELSEWHERE or a dict
    of counts. `send(recipient, token, days, expires_at)` must return True/False; the default is
    `email_service.send_api_token_expiry_notice`."""
    from sqlalchemy import or_, update
    from services.api_token_service import naive_utc
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    from utils.audit import log_action, system_actor
    if not claim_date(session, JOB_NAME, today or utc_today()):
        logger.info("[TOKENS] today's expiry notices are already claimed.")
        return CLAIMED_ELSEWHERE
    counts = {'sent': 0, 'failed': 0, 'skipped': 0}
    with job_run(JOB_NAME) as outcome:
        moment = naive_utc(now) or datetime.now(timezone.utc).replace(tzinfo=None)
        horizon = moment + timedelta(days=max(NOTICE_DAYS))
        candidates = (session.query(ApiToken)
                      .filter(ApiToken.is_active.is_(True), ApiToken.expires_at.isnot(None),
                              ApiToken.expires_at > moment, ApiToken.expires_at <= horizon)
                      .order_by(ApiToken.expires_at, ApiToken.id).all())
        if send is None:
            from services.email_service import send_api_token_expiry_notice as send
        for token in candidates:
            days = _due_notice(token.expires_at, moment)
            previous = token.expiry_notice_days
            if days is None or (previous is not None and previous <= days):
                continue
            won = session.execute(
                update(ApiToken)
                .where(ApiToken.id == token.id, ApiToken.is_active.is_(True),
                       or_(ApiToken.expiry_notice_days.is_(None), ApiToken.expiry_notice_days > days))
                .values(expiry_notice_days=days)
                .execution_options(synchronize_session=False)).rowcount == 1
            session.commit()
            if not won:
                continue
            recipient = _recipient(session, token)
            if not recipient:
                counts['skipped'] += 1
                continue
            if send(recipient, token, days, token.expires_at):
                counts['sent'] += 1
                log_action('api_token_expiry_notice', target_type='api_token', target_id=str(token.id),
                           detail=(f"Sent the {days}-day expiry notice for API token #{token.id} '{token.name}' "
                                   f"(expires {token.expires_at:%Y-%m-%d %H:%M} UTC) to its creator"),
                           actor=system_actor(JOB_NAME))
                continue
            counts['failed'] += 1
            session.execute(update(ApiToken).where(ApiToken.id == token.id, ApiToken.expiry_notice_days == days)
                            .values(expiry_notice_days=previous).execution_options(synchronize_session=False))
            session.commit()
        outcome.report(succeeded=counts['sent'], failed=counts['failed'], skipped=counts['skipped'])
        if counts['failed']:
            outcome.note('Some notices were not sent (mail is not configured, or sending failed; see the log).')
    return counts
