"""LOGIN-06: which local user a Keycloak subject (`sub`) belongs to, and what happens when it changes.

The person is their e-mail address (KC-02). `dashboard_user.id` is the local key: memberships, notification
preferences, team rows, audit rows and more store it, three of them behind a foreign key without ON UPDATE CASCADE
(internal plan LOGIN-06, §1). It is never rewritten. A Keycloak account deleted and re-created
with the same e-mail (or an IdP link that changed) gives the same person a new subject; that subject is recorded in
`dashboard_user.keycloak_subject` (NULL = the id is the subject) and every admin API call uses `User.keycloak_id`.

The sign-in (`routes/auth.py::callback`) and the Keycloak sync (`KeycloakService.sync_local_users`) both go through
here, so they agree on which row a subject belongs to.
"""
import logging
import uuid
from typing import NamedTuple

from sqlalchemy import and_, func, or_

logger = logging.getLogger(__name__)

#: The audit action of a recorded subject change (SIEM event 1017, services/siem_service.py).
SUBJECT_CHANGED_ACTION = 'login_subject_changed'


def normalize_email(email):
    """The e-mail as compared and stored for a new row: stripped and lower-cased (the form KC-01 writes)."""
    return (email or '').strip().lower()


class EmailMatch(NamedTuple):
    """What an e-mail matched (LOGIN-07-F2).

    `user`: the row whose stored e-mail is exactly the given one, else the lowest-id row equal to it ignoring case,
    else None. `count`: how many rows are equal to it ignoring case. `refused`: more than one row matched and one of
    them is deactivated; the sign-in refuses such a person like a deactivated account and the sync leaves the rows
    alone, because which row is the person cannot be decided without letting a deactivated account in through its
    case-only twin.
    """
    user: object
    count: int
    refused: bool


def match_email(session, email):
    """LOGIN-07-F2: the rows `email` matches, ignoring case, with the exact match preferred (see `EmailMatch`).

    Rows that differ only by the case of their e-mail cannot be created since LOGIN-07 (both paths store and compare
    lower-case) and migration 219 adds a unique index on `lower(email)`; an older database may still hold such a pair.
    The stored value is never rewritten here.
    """
    from models.dashboard import User
    normalized = normalize_email(email)
    if not normalized:
        return EmailMatch(None, 0, False)
    rows = (session.query(User)
            .filter(func.lower(User.email) == normalized)
            .order_by(User.id)
            .all())
    if not rows:
        return EmailMatch(None, 0, False)
    given = (email or '').strip()
    user = next((row for row in rows if row.email == given), rows[0])
    refused = len(rows) > 1 and any(row.role == 'deactivated' for row in rows)
    if len(rows) > 1:
        logger.warning("E-mail matches %d accounts that differ only by its case (local ids %s); %s",
                       len(rows), ', '.join(str(row.id) for row in rows),
                       'one is deactivated, so the match is refused' if refused else f'local id {user.id} is used')
    return EmailMatch(user, len(rows), refused)


def find_by_email(session, email):
    """LOGIN-07: the row whose e-mail is `email`, ignoring case, or None (also for an empty e-mail).

    LOGIN-07-F2: the row whose stored e-mail equals `email` exactly comes first, then the lowest id. A caller that
    lets a person in (the sign-in, the Keycloak sync) uses `match_email` instead, which also says when the match must
    be refused.
    """
    return match_email(session, email).user


def emails_with_role(roles):
    """LOGIN-07-F1: a select of the lower-cased e-mails of the users whose role is in `roles`.

    For `func.lower(column).in_(emails_with_role(...))` on a column that stores an e-mail (e.g.
    `AIReview.assessed_by_email`), so a case-only difference neither drops nor duplicates a row the way a join on
    `User.email` would. LOGIN-07-F2: an e-mail held by several rows that differ only by case (impossible since
    LOGIN-07 and migration 219, possible in an older database) counts only when every one of those rows has a role in
    `roles`: which row the stored e-mail meant cannot be told, so a deactivated or less trusted twin withholds the
    trust rather than one row lending its role to the other.
    """
    from sqlalchemy import false, select
    from models.dashboard import User
    return (select(func.lower(User.email))
            .where(User.email.isnot(None))
            .group_by(func.lower(User.email))
            .having(func.bool_and(func.coalesce(User.role.in_(list(roles)), false()))))


def _drop_role_emails(emails, roles):
    """`emails` without the addresses of users whose role is in `roles`, in the same order (see
    `drop_read_only_role_emails` for the rules: ignoring case, a twin row with another role keeps the address, one
    SELECT, blank and non-string entries returned unchanged)."""
    from models import db
    from models.dashboard import User
    emails = list(emails or [])
    wanted = {e.strip().lower() for e in emails if isinstance(e, str) and e.strip()}
    if not wanted:
        return emails
    blocked = {row[0] for row in db.session.execute(
        emails_with_role(roles).where(func.lower(User.email).in_(wanted)))}
    if not blocked:
        return emails
    return [e for e in emails if not (isinstance(e, str) and e.strip().lower() in blocked)]


def drop_deactivated_role_emails(emails):
    """ACCESS-R2: `emails` without the addresses of deactivated accounts, whatever put the address on the list (a grant,
    a Product contact, an extra address). Same rules as `drop_read_only_role_emails`: a twin row that is not
    deactivated keeps the address."""
    from utils.roles import DEACTIVATED
    return _drop_role_emails(emails, (DEACTIVATED,))


def drop_read_only_role_emails(emails):
    """KC-03 part 2: `emails` without the addresses of read-only users (the manager), in the same order.

    A manager's mail is the weekly manager report and nothing else, so every other sender passes its recipients
    through here. Compared ignoring case (`emails_with_role`, so a twin row that is not read-only keeps the address).
    One SELECT; an empty list or an all-blank list costs none. Blank and non-string entries are returned unchanged,
    for the caller's own clean-up to deal with. A grant, a Product contact or an extra address all arrive here the
    same way: where an address came from is not asked.
    """
    from utils.roles import READ_ONLY_ROLES
    return _drop_role_emails(emails, READ_ONLY_ROLES)


def drop_unmailable_role_emails(emails):
    """`emails` without the addresses of read-only users (the manager) and of deactivated accounts, in one SELECT.

    The send funnel's filter. Same rules as `drop_read_only_role_emails`, with one set of roles: an address held by
    twin rows that differ only by case (one manager, one deactivated) counts as blocked, because every twin has a
    role that cannot receive the mail; a twin with any other role keeps the address.
    """
    from utils.roles import DEACTIVATED, READ_ONLY_ROLES
    return _drop_role_emails(emails, (*READ_ONLY_ROLES, DEACTIVATED))


def find_by_subject(session, subject):
    """The row linked to `subject`, or None.

    A row whose link moved to another subject no longer stands for its old id's account, so an id match alone is not
    enough: the id counts only while `keycloak_subject` is empty.
    """
    from models.dashboard import User
    if not subject:
        return None
    return (session.query(User)
            .filter(or_(User.keycloak_subject == subject,
                        and_(User.id == subject, User.keycloak_subject.is_(None))))
            .order_by(User.keycloak_subject.is_(None))          # an explicit link before a bare id
            .first())


def new_user(session, subject, name, email):
    """A new, unsaved `User` for a subject no row is linked to.

    The id is the subject, as before, unless a row whose link moved elsewhere still holds that id; then the new row
    gets a random local id and records the subject as its link. LOGIN-07: the e-mail is stored lower-case, like KC-01.
    """
    from models.dashboard import User
    from services.whats_new import version_for_new_account
    email = normalize_email(email) or email
    if session.get(User, subject) is None:
        user = User(subject, name, email)
    else:
        user = User(str(uuid.uuid4()), name, email)
        user.keycloak_subject = subject
    user.whats_new_dismissed_version = version_for_new_account()
    return user


def subject_change(user, subject):
    """`(old, new)` when `subject` differs from the row's link, else None."""
    if not subject or user.keycloak_id == subject:
        return None
    return user.keycloak_id, subject


def record_subject(user, subject):
    """Link the row to `subject`. The id is never touched; a subject equal to the id is stored as NULL."""
    user.keycloak_subject = None if subject == user.id else subject


def change_detail(user, change, source):
    """The audit text of a subject change: e-mail, old and new subject, where it was seen. Never a token."""
    old, new = change
    return (f"Keycloak subject of {user.email} changed from {old} to {new} ({source}); "
            f"the account keeps its local id {user.id}")


def warn_subject_change(user, change, source):
    old, new = change
    logger.warning("Keycloak subject changed for %s: %s -> %s (%s); local id %s kept",
                   user.email, old, new, source, user.id)


# LOGIN-08 step 1 (observe only): both paths above match a person by e-mail without looking at Keycloak's
# `email_verified`. Nothing here changes who signs in as whom; a match by e-mail that arrives without a verified e-mail
# is recorded, so step 2 (no e-mail matching for an unverified address) can be judged by what it would refuse.

#: The audit action of an e-mail match without a verified e-mail (SIEM event 1018, services/siem_service.py).
UNVERIFIED_MATCH_ACTION = 'login_email_unverified_match'

#: The sync sees every account every 15 minutes; one row per account and day is enough to count them.
UNVERIFIED_SYNC_REPEAT_HOURS = 24


def email_verified_state(claims, key='email_verified'):
    """None when `claims[key]` says the e-mail is verified, else 'false' or 'absent'.

    `email_verified` in the ID token / userinfo, `emailVerified` in the Admin API's user representation. Only a JSON
    true (or the string "true") counts as verified; a missing key and a null value are 'absent', anything else 'false'.
    """
    value = claims.get(key) if isinstance(claims, dict) else None
    if value is True or (isinstance(value, str) and value.strip().lower() == 'true'):
        return None
    if value is None:
        return 'absent'
    return 'false'


def unverified_match_detail(source, state, same_subject, refused_link=False):
    """The audit text of an e-mail match without a verified e-mail: the path, the claim's state and whether the row's
    subject link is the incoming subject. No e-mail, no subject, no token: the row's target names the account.
    `refused_link`: LOGIN-08 step 2 refused to move the account to the new subject, so the observation query tells
    these rows apart from the accepted ones and from a deactivated account's refusal."""
    subject = ("the account's Keycloak subject is the same, so a subject-only match would also find it"
               if same_subject else
               "the account's Keycloak subject differs, so a subject-only match would not find it")
    text = f"{source} matched this account by e-mail while email_verified was {state}; {subject}"
    if refused_link:
        text += "; the account was not linked to the new subject (LOGIN-08 step 2)"
    return text


def unverified_email_kept_detail(source, state):
    """Review 086 A1: the audit text when a subject match brought a different e-mail Keycloak has not verified and the
    stored e-mail was kept. No e-mail, no subject."""
    return (f"{source} found this account by its Keycloak subject with a different e-mail while email_verified was "
            f"{state}; the stored e-mail was kept (LOGIN-08)")


def warn_unverified_email_kept(user, source, state):
    logger.warning("%s found local id %s by its subject with a different e-mail while email_verified was %s; "
                   "the stored e-mail was kept (LOGIN-08)", source, user.id, state)


def warn_unverified_match(user, source, state, same_subject):
    logger.warning("%s matched local id %s by e-mail while email_verified was %s (subject %s); "
                   "nothing changed (LOGIN-08 step 1)",
                   source, user.id, state, 'same' if same_subject else 'differs')


def unverified_match_seen_recently(session, user, detail):
    """Whether the same observation was recorded for this row within UNVERIFIED_SYNC_REPEAT_HOURS (the sync's guard)."""
    from datetime import datetime, timedelta, timezone
    from models.dashboard import AuditLog
    since = (datetime.now(timezone.utc) - timedelta(hours=UNVERIFIED_SYNC_REPEAT_HOURS)).replace(tzinfo=None)
    return session.query(AuditLog.id).filter(
        AuditLog.action == UNVERIFIED_MATCH_ACTION,
        AuditLog.target_type == 'user',
        AuditLog.target_id == str(user.id),
        AuditLog.detail == detail,
        AuditLog.timestamp >= since,
    ).first() is not None


# LOGIN-08 step 2 (user decision 2026-10-09, internal plan LOGIN-08-F1): an e-mail match whose
# e-mail Keycloak has not verified does not move an account to another Keycloak subject. That is the account-takeover
# path: anyone who gets a Keycloak account with somebody's address (an identity provider that does not verify it, an
# e-mail changed in Keycloak) would otherwise be linked to that person's row. A match with the account's own subject
# still signs in as before (production 2026-10-09: 45 unverified matches, every one with the same subject). The way
# out for an account legitimately re-created in Keycloak is to verify its e-mail there; the next sign-in or sync then
# links it as LOGIN-06 does.


def unverified_link_refused(user, subject, state):
    """True when an e-mail match must not link `user` to `subject`: `state` (from `email_verified_state`) says the
    e-mail is not verified and `subject` is not the account's own."""
    return bool(state) and subject_change(user, subject) is not None


def refused_link_detail(user, subject, state, source):
    """The `login_blocked` text of a refused link: the account's and the incoming subject, the claim's state, the
    path. Never the e-mail or a token; the row's target names the account."""
    return (f"{source} refused: the e-mail address matches this account, which is linked to Keycloak subject "
            f"{user.keycloak_id}, but it arrived with subject {subject} and Keycloak has not verified the address "
            f"(email_verified was {state}); the account was not linked to the new subject (LOGIN-08 step 2)")


def warn_refused_link(user, subject, state, source):
    logger.warning("%s refused: local id %s (Keycloak subject %s) matched by e-mail with subject %s while "
                   "email_verified was %s; not linked (LOGIN-08 step 2)",
                   source, user.id, user.keycloak_id, subject, state)
