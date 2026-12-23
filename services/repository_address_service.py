"""services/repository_address_service.py -- who may point an Environment at a repository (SEC-14).

An Environment's repository address (`NativeEnvironment.source_code_management_uri`) decides which repository a
connection's credential is used on: the issue-target bridge for a Project without a binding
(`issue_target_service.bound_targets`), the manual-scan clone (`manual_scan_service.resolve_scm_target`) and AI
review's file reads (`FindingsService.resolve_repository`). Before SEC-14 any maintainer, and any CI upload, could point
it at another team's repository on the same host, and the connection's account would then open issues there, clone it
and read its files.

The user's decision (2026-10-04, option a):

- An address on a host **with a connection** (`is_connection_host`: a saved connection, enabled or not, the legacy
  virtual GitLab host, or GitHub's hosts) is set, changed or cleared only by the Project's owner, an admin or a
  sec_admin (`may_change_address`, the same people who may bind the issue tracker). A maintainer edits everything else
  and may set an address on a host without a connection (`needs_authority`).
- A CI upload fills an empty address. It never changes an existing, different one: the address it sent becomes the
  Environment's proposal (`apply_ci_address`), which an owner, admin or sec_admin accepts or dismisses on the project
  page (`accept_proposal`, `dismiss_proposal`). Only the latest proposal is kept, and the upload succeeds as before.
- Existing addresses stay as they are; nothing changes retroactively.

The readers are unchanged: they read only the stored address, which is now owner-level. Nothing outside this module,
the two routes and the project page reads the proposal columns (a test pins the list of files).
"""
import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit

from utils.safe_links import strip_url_userinfo

logger = logging.getLogger(__name__)

AUDIT_TARGET = 'environment'
ACTION_PROPOSED = 'environment_scm_proposed'
ACTION_ACCEPTED = 'environment_scm_proposal_accepted'
ACTION_DISMISSED = 'environment_scm_proposal_dismissed'
ACTION_REFUSED = 'environment_scm_change_refused'

#: The column widths (models/native.py, migration 207): an address that does not fit is never proposed, so a long one
#: cannot fail the upload that sent it.
_URI_MAX = 500
_SOURCE_MAX = 255


def address_host(uri):
    """The host of a repository address as connections compare it (lower case, no trailing dot), or ''. An address
    written without a scheme still names its host, as the legacy host checks read it."""
    text = (uri or '').strip() if isinstance(uri, str) else ''
    if not text:
        return ''
    from services.integrations.urls import normalise_host
    try:
        return normalise_host(urlsplit(text if '//' in text else f'https://{text}').hostname)
    except ValueError:
        return ''


def is_connection_host(uri, settings=None):
    """Whether `uri` is on a host a connection's credential is used on: a saved connection (enabled or not: switching
    one on later must not make an address a maintainer set live), the legacy settings' virtual connections, or
    GitHub's hosts, which the issue bridge treats as GitHub's whether or not a GitHub connection exists yet."""
    host = address_host(uri)
    if not host:
        return False
    from services.integrations import connections
    if host in connections.GITHUB_HOSTS:
        return True
    return connections.by_host(host, settings) is not None


def _comparable(uri):
    """`uri` as the readers tell repositories apart: host lower case, `.git` and outer slashes off
    (`urls.repository_ref`); the stripped text when it cannot be read as a repository address."""
    from services.integrations.urls import try_repository_ref
    text = (uri or '').strip() if isinstance(uri, str) else ''
    if not text:
        return None
    ref = try_repository_ref(text)
    if ref is None:
        return ('text', text.rstrip('/'))
    return ('ref', ref.host, ref.port, ref.path)


def same_address(a, b):
    """Whether two addresses name the same repository (two empty ones do)."""
    return _comparable(a) == _comparable(b)


def may_change_address(user, project_id):
    """An admin or sec_admin, or a person with owner access to the Project: who may bind its issue tracker
    (`issue_binding_service.may_bind`) may also say which repository it is."""
    from services.issue_binding_service import may_bind
    return may_bind(user, project_id)


def needs_authority(old, new, settings=None):
    """Whether changing an Environment's address from `old` to `new` takes owner, admin or sec_admin: it moves it
    to, or away from, a host with a connection. Setting the same address again does not."""
    if same_address(old, new):
        return False
    return is_connection_host(old, settings) or is_connection_host(new, settings)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _clear(environment):
    environment.proposed_scm_uri = None
    environment.proposed_scm_uri_at = None
    environment.proposed_scm_uri_source = None


def clear_if_settled(environment):
    """Drop the proposal when the stored address now names the same repository (an owner typed it in)."""
    if environment.proposed_scm_uri and same_address(environment.proposed_scm_uri,
                                                     environment.source_code_management_uri):
        _clear(environment)


def ci_warning(field, sent, stored):
    """The upload's warning when its address became a proposal (API text: English, never translated)."""
    return (f"{field} {sent!r} differs from the environment's {stored!r}; the environment keeps its address and "
            f"{sent!r} was recorded as a proposal for the Project's owner to accept or dismiss on the project page.")


def apply_ci_address(session, environment, sent, *, actor=None, created=False, field='source_code_management_uri'):
    """What a CI upload does with the address it sent, for an Environment it found or created. Returns the warning
    for the upload's answer, or None.

    - nothing sent, or the Environment was just created with it: nothing;
    - no address stored: the sent one is stored (as before SEC-14);
    - the same repository: nothing;
    - another one: the stored address stays and the sent one becomes the proposal (the latest replaces an earlier
      one), with when and which principal sent it. A new or different proposal leaves an audit row staged in the
      upload's own transaction, so the two commit together.

    Never raises for the proposal's sake: an address too long to keep is logged and left out, and a failure to stage
    the audit row is logged; the upload goes on either way.
    """
    if not sent or created:
        return None
    sent = strip_url_userinfo(sent)         # SEC-14b: the callers send a cleaned address; this covers any other
    stored = environment.source_code_management_uri
    if not stored:
        environment.source_code_management_uri = sent
        session.flush()
        return None
    if same_address(stored, sent):
        return None
    if len(sent) > _URI_MAX:
        logger.warning('[SEC-14] Environment %s: a CI upload sent a %d-character repository address; not proposed.',
                       environment.id, len(sent))
        return None
    from utils.audit import principal_label
    changed = not same_address(environment.proposed_scm_uri, sent)
    environment.proposed_scm_uri = sent
    environment.proposed_scm_uri_at = _now()
    label = principal_label(actor) if actor is not None else None
    environment.proposed_scm_uri_source = label[:_SOURCE_MAX] if label else None
    if changed:
        try:
            from utils.audit import log_action
            log_action(ACTION_PROPOSED, target_type=AUDIT_TARGET, target_id=str(environment.id),
                       detail=f"CI upload proposed repository address {sent!r} for environment "
                              f"{environment.name!r}; it keeps {stored!r} until the Project's owner decides",
                       session=session, commit=False, actor=actor)
        except Exception:
            logger.exception('[SEC-14] Environment %s: the proposal audit row could not be staged.', environment.id)
    session.flush()
    return ci_warning(field, sent, stored)


class ProposalError(Exception):
    """Nothing to decide (no proposal), or the proposal is not an address that can be stored."""


def is_proposal_shown(environment, shown):
    """Whether `shown` (the address the person's page displayed when they decided) is the Environment's proposal
    right now. A CI upload replaces the proposal at any time, so a decision applies only to the proposal that was
    read; an empty or missing `shown` never matches. Nothing to compare (no proposal) is left to the decision, which
    reports it as `ProposalError`."""
    if not isinstance(shown, str) or not shown.strip():
        return False
    if not environment.proposed_scm_uri:
        return True
    return same_address(environment.proposed_scm_uri, shown)


def accept_proposal(session, environment, actor):
    """Store the proposed address and clear the proposal; the audit row is staged in the caller's transaction
    (`log_action(..., commit=False)`), which commits both. The caller has checked `may_change_address`."""
    from utils.audit import log_action
    from utils.safe_links import http_repository_url
    proposed = environment.proposed_scm_uri
    if not proposed:
        raise ProposalError('no proposal')
    uri, _notice = http_repository_url(proposed)       # SEC-14b: stored without credentials, if one ever had them
    if not uri:
        raise ProposalError('not an address')
    previous = environment.source_code_management_uri
    environment.source_code_management_uri = uri
    source = environment.proposed_scm_uri_source
    _clear(environment)
    log_action(ACTION_ACCEPTED, target_type=AUDIT_TARGET, target_id=str(environment.id),
               detail=f"Repository address of environment {environment.name!r} changed from {previous!r} to "
                      f"{uri!r} (proposed by {source or 'a CI upload'})",
               session=session, commit=False, actor=actor)
    return uri


def dismiss_proposal(session, environment, actor):
    """Clear the proposal and keep the address; audited in the caller's transaction like `accept_proposal`."""
    from utils.audit import log_action
    proposed = environment.proposed_scm_uri
    if not proposed:
        raise ProposalError('no proposal')
    source = environment.proposed_scm_uri_source
    _clear(environment)
    log_action(ACTION_DISMISSED, target_type=AUDIT_TARGET, target_id=str(environment.id),
               detail=f"Proposed repository address {proposed!r} for environment {environment.name!r} dismissed "
                      f"(proposed by {source or 'a CI upload'}); it keeps "
                      f"{environment.source_code_management_uri!r}",
               session=session, commit=False, actor=actor)


def pending_proposals(project_id):
    """The Project's Environments with a pending proposal, by name: what the project page shows."""
    from models import db
    from models.native import NativeEnvironment
    return (db.session.query(NativeEnvironment)
            .filter(NativeEnvironment.product_id == project_id, NativeEnvironment.proposed_scm_uri.isnot(None))
            .order_by(NativeEnvironment.name, NativeEnvironment.id).all())
