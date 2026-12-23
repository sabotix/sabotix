"""ISSUE-AUTOBIND-01 part D: the approved issue target list, and what a Project's owner may choose from it.

Who writes what (plan sections 6 and 9):
- The list (`n_issue_target_approval`, migration 261): **admin and sec_admin** only (`WRITE_ROLES`). An entry is a saved
  connection that takes issues plus a target on it, validated when it is approved: a definite refusal (`target_missing`,
  `rejected`, `target_refused`, `forbidden`) is not approved, anything else is, with the tracker's name for it. Every
  write is audited in its own transaction (`issue_target_approval_create` / `issue_target_approval_delete`).
- A Project's row: admin and sec_admin choose any connection and target (the full form, as before). A Project's
  **owner** (owner access, not one of those roles) chooses one of three things and nothing else: the Project's own
  repository (implicitly approved: the people who read the repository read its findings), an approved target, or "use
  the default" (the row is removed, so the Product default, the installation default or the repository answers). The
  server decides, not the form: `owner_may_target` is checked by the routes that take a connection and a target from an
  owner (save, validate, check workflow), and `owner_pick` is the one write the owner's select makes.

What the list does **not** do: `issue_target_service.creation_decision` never reads it, so a binding whose target is not
on the list (set earlier by an admin, or approved once and removed since) keeps working. Such a row is marked
"Not on the approved list" (the Project page, the rollout preview); removing an entry changes no binding and no issue
link (plan 6.4, owner decision Q3 a).

Statements: `approved_pairs` and `usage` are one statement each; the picker for one Project is the approvals (1), the
Project's addresses (2), one resolution without the Project's own row (at most 3) and nothing per option.
"""
import logging
from dataclasses import dataclass

from flask_babel import gettext
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from services import issue_binding_service as bindings
from services import issue_target_service as targets
from utils.errors import N_

logger = logging.getLogger(__name__)

#: Who writes the list: the roles that bind any Project's target (K11), no Project owner.
WRITE_ROLES = frozenset({'admin', 'sec_admin'})
AUDIT_TARGET = 'issue_target_approval'
NOTE_MAX_LEN = 200

#: The picker's values. An approved target is `approved:<id>`.
CHOICE_DEFAULT = 'default'
CHOICE_REPOSITORY = 'repository'
CHOICE_KEEP = 'keep'
CHOICE_APPROVED_PREFIX = 'approved:'


class OwnerNotAllowed(Exception):
    """A Project's owner asked for a target that is neither the Project's repository nor on the approved list (or for a
    choice the select never offers). The route answers 403 with a fixed sentence."""


def may_write(user):
    """Whether `user` writes the approved list (`WRITE_ROLES`)."""
    return bool(user is not None and getattr(user, 'is_authenticated', False)
                and getattr(user, 'role', None) in WRITE_ROLES)


def is_staff_binder(user):
    """Whether `user` binds any Project to any target (admin, sec_admin): the full form. A Project's owner who is not
    one of them gets the picker (`may_bind` still says whether they may bind this Project at all)."""
    return bool(user is not None and getattr(user, 'role', None) in bindings.BINDING_ROLES)


def _key(connection_id, ref):
    return (int(connection_id), bindings._norm(ref))


# -- the list ----------------------------------------------------------------------------------------------------------

def approvals():
    """Every entry, by connection name then target: one statement (the connection is joined)."""
    from models import db
    from models.native import NativeIntegrationConnection as Connection, NativeIssueTargetApproval as Approval
    return (db.session.query(Approval).join(Connection, Connection.id == Approval.connection_id)
            .order_by(func.lower(Connection.name), func.lower(Approval.target_ref), Approval.id).all())


def approved_pairs():
    """{(connection id, target casefolded)} of every entry: one statement."""
    from models import db
    from models.native import NativeIssueTargetApproval as Approval
    return {_key(cid, ref) for cid, ref in db.session.query(Approval.connection_id, Approval.target_ref).all()}


def is_approved(connection_id, ref):
    """Whether `(connection_id, ref)` is on the list (the target compared as the unique index does, case aside)."""
    from models import db
    from models.native import NativeIssueTargetApproval as Approval
    try:
        connection_id = int(connection_id)
    except (TypeError, ValueError):
        return False
    return db.session.query(Approval.id).filter(
        Approval.connection_id == connection_id,
        func.lower(Approval.target_ref) == bindings._norm(ref)).first() is not None


def usage():
    """{(connection id, target casefolded): {'projects': n, 'products': n, 'installation': bool}}: who uses a target,
    by the binding rows, for the "Used by" column. One grouped statement."""
    from models import db
    from models.native import NativeIssueTrackerBinding as Binding
    found = {}
    for cid, ref, scope, count in (db.session.query(Binding.connection_id, func.lower(Binding.target_ref),
                                                    Binding.scope_type, func.count(Binding.id))
                                   .group_by(Binding.connection_id, func.lower(Binding.target_ref),
                                             Binding.scope_type).all()):
        entry = found.setdefault((cid, ref), {'projects': 0, 'products': 0, 'installation': False})
        if scope == bindings.SCOPE_PROJECT:
            entry['projects'] += count
        elif scope == bindings.SCOPE_PRODUCT:
            entry['products'] += count
        else:
            entry['installation'] = True
    return found


def clean_note(text):
    """The note as stored: spaces trimmed and collapsed, None for none. `BindingInputError` for a control character or
    one longer than `NOTE_MAX_LEN`."""
    note = ' '.join(str(text or '').split())
    if not note:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in note):
        raise bindings.BindingInputError(N_('A note cannot contain control characters.'))
    if len(note) > NOTE_MAX_LEN:
        raise bindings.BindingInputError(N_('The note is longer than %(max)s characters.'), max=NOTE_MAX_LEN)
    return note


def _describe(connection, ref, name, note):
    text = f'{connection.name} ({connection.host}) {ref}'
    if name:
        text += f', name: {name}'
    if note:
        text += f', note: {note}'
    return text


def add(connection_id, target_ref, note, *, actor=None, validator=None):
    """Approve a target: validate it first, then write the entry and its audit row in one transaction. Returns
    (entry, validation). Raises `BindingInputError` (no connection that takes issues, a malformed target or note, already
    on the list) and `BindingRefused` (the tracker's definite refusal: nothing is written). `validator` is for tests
    (`validate_target`'s signature)."""
    from models import db
    from models.native import NativeIssueTargetApproval as Approval
    from utils.audit import log_action
    connection = bindings.saved_connection(connection_id)
    ref = bindings.clean_target_ref(connection.provider, target_ref)
    note = clean_note(note)
    if is_approved(connection.id, ref):
        raise bindings.BindingInputError(N_('This target is already on the approved list.'))
    validation = bindings._validate(validator, connection, ref, {}, {})
    if validation.blocking:
        raise bindings.BindingRefused(validation)
    entry = Approval(connection_id=connection.id, target_ref=ref, target_name=(validation.name or '')[:255] or None,
                     note=note, created_by_id=_actor_user_id(actor))
    db.session.add(entry)
    try:
        with db.session.begin_nested():
            db.session.flush()
    except IntegrityError as exc:
        # Only the unique index means "someone approved it a moment ago".
        if getattr(exc.orig, 'pgcode', None) != '23505':
            raise
        raise bindings.BindingInputError(N_('This target is already on the approved list.')) from None
    log_action('issue_target_approval_create', target_type=AUDIT_TARGET, target_id=entry.id,
               detail=f'{_describe(connection, ref, entry.target_name, note)}; {bindings._outcome(validation)}',
               session=db.session, commit=False, actor=actor)
    db.session.commit()
    return entry, validation


def _actor_user_id(actor):
    """The `dashboard_user.id` of a human actor (None for any other), for `created_by_id`."""
    return getattr(actor, 'user_id', None)


def remove(approval_id, *, actor=None):
    """Take an entry off the list: False when there was none. No binding changes, and no issue link (plan 6.4)."""
    from models import db
    from models.native import NativeIssueTargetApproval as Approval
    from utils.audit import log_action
    try:
        entry = db.session.get(Approval, int(approval_id))
    except (TypeError, ValueError):
        entry = None
    if entry is None:
        return False
    detail = _describe(entry.connection, entry.target_ref, entry.target_name, entry.note)
    entry_id = entry.id
    db.session.delete(entry)
    log_action('issue_target_approval_delete', target_type=AUDIT_TARGET, target_id=entry_id, detail=detail,
               session=db.session, commit=False, actor=actor)
    db.session.commit()
    return True


# -- what an owner may choose ------------------------------------------------------------------------------------------

def owner_may_target(project_id, connection, ref):
    """Whether a Project's owner may bind `connection` and the cleaned `ref`: the Project's own repository, or an
    approved target. The one server-side rule behind every route that takes a connection and a target from an owner."""
    if connection is None:
        return False
    if is_approved(connection.id, ref):
        return True
    own = targets.repository_target(project_id)
    return own is not None and own[0].id == connection.id and bindings._norm(own[1]) == bindings._norm(ref)


@dataclass(frozen=True)
class Option:
    value: str
    label: str
    group: str            # 'default' | 'repository' | 'approved' | 'current'
    selected: bool = False
    note: str = ''


def _approval_label(entry):
    label = f'{entry.connection.name} › {entry.target_ref}'
    return f'{label} — {entry.note}' if entry.note else label


def picker(project_id, binding):
    """What the owner's select draws for Project `project_id` with Project row `binding` (None for none): the options,
    the sentence under it (what "use the default" gives), and whether the row is off the list.

    Options, in order: "Use the default for this project"; "This project's repository" when its address resolves;
    one per approved target whose connection takes issues; and, when the Project's row is on none of these, the row
    itself as the selected option ("... (not on the approved list)") that keeps it (`CHOICE_KEEP`)."""
    entries = [e for e in approvals() if bindings.takes_issues(e.connection)]
    own = targets.repository_target(project_id)
    current = None
    if binding is not None:
        current = _key(binding.connection_id, binding.target_ref)
    chosen = None
    options = [Option(CHOICE_DEFAULT, gettext('Use the default for this project'), 'default', binding is None)]
    if own is not None:
        is_current = current is not None and current == _key(own[0].id, own[1])
        chosen = chosen or is_current
        options.append(Option(CHOICE_REPOSITORY,
                              gettext("This project's repository: %(host)s › %(path)s", host=own[0].host, path=own[1]),
                              'repository', is_current))
    for entry in entries:
        is_current = (not chosen) and current is not None and current == _key(entry.connection_id, entry.target_ref)
        chosen = chosen or is_current
        options.append(Option(f'{CHOICE_APPROVED_PREFIX}{entry.id}', _approval_label(entry), 'approved', is_current))
    off_list = binding is not None and not chosen
    if off_list:
        label = gettext('%(connection)s › %(target)s (not on the approved list)',
                        connection=binding.connection.name, target=binding.target_ref)
        options.append(Option(CHOICE_KEEP, label, 'current', True))
    fallback = targets.resolve_target(project_id, preview=True, ignore_own=True)
    return {'options': options, 'off_list': off_list, 'fallback': fallback,
            'fallback_problem': targets.problem_sentence(fallback.problem) if fallback.problem else '',
            'has_choice': len(options) > 1}


def owner_pick(project_id, choice, *, actor=None, validator=None):
    """The one write the owner's select makes. `choice` is a `picker` value. Returns (outcome, binding, validation):
    `'removed'` / `'none'` for the default (a row existed or not), `'kept'` for "keep", `'saved'` / `'created'` for a
    target. Raises `OwnerNotAllowed` for anything the select does not offer this Project (an unknown value, an entry
    that is gone, a repository that does not resolve), `BindingInputError` and `BindingRefused` as `save_binding`.

    The target comes from the server's own rows (the repository's address, the approval entry), never from the form."""
    choice = str(choice or '').strip()
    if choice == CHOICE_KEEP:
        return 'kept', bindings.binding_for(project_id), None
    if choice == CHOICE_DEFAULT:
        removed = bindings.delete_binding(project_id, actor=actor)
        return ('removed' if removed else 'none'), None, None
    if choice == CHOICE_REPOSITORY:
        own = targets.repository_target(project_id)
        if own is None:
            raise OwnerNotAllowed('repository does not resolve')
        connection, ref = own[0], own[1]
        detail = 'owner chose the project repository'
    elif choice.startswith(CHOICE_APPROVED_PREFIX):
        from models import db
        from models.native import NativeIssueTargetApproval as Approval
        try:
            entry = db.session.get(Approval, int(choice[len(CHOICE_APPROVED_PREFIX):]))
        except ValueError:
            entry = None
        if entry is None:
            raise OwnerNotAllowed('not on the approved list')
        connection, ref = entry.connection, entry.target_ref
        detail = f'owner chose approved target #{entry.id}'
    else:
        raise OwnerNotAllowed('unknown choice')
    existed = bindings.binding_for(project_id) is not None
    binding, validation, created = bindings.save_binding(
        project_id, connection.id, ref, enabled=True, actor=actor, validator=validator, detail=detail)
    return ('created' if created and not existed else 'saved'), binding, validation


def binding_is_off_list(project_id, binding):
    """Whether Project row `binding` names a target that is neither approved nor the Project's own repository: the page's
    "Not on the approved list" mark. False without a row. Statements: the entry lookup, and the addresses only when the
    entry is missing."""
    if binding is None:
        return False
    if is_approved(binding.connection_id, binding.target_ref):
        return False
    own = targets.repository_target(project_id)
    return not (own is not None and own[0].id == binding.connection_id
                and bindings._norm(own[1]) == bindings._norm(binding.target_ref))
