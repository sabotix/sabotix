"""DAST-20-A: the DAST host allow-list (`n_dast_scan_host`), the control on which hosts the platform may scan.

Plan: internal plan DAST-20, 1.2 and 7; owner decision Q1 (2026-10-25).

- **Who writes (Q1).** A Product's rows are written by the Product's owner, an admin and a sec_admin; an
  installation-wide row (exact, or a `*.example.com` suffix row) by an admin only. A Project maintainer writes DAST scan
  definitions and cannot add a host: a maintainer cannot point a scan at a host the Product's owner did not list.
- **What a row says.** An exact DNS name (Product rows) or a suffix (installation rows only), the port (NULL: the
  scheme's default, 80 or 443), the schemes (`https`, or `http,https`: plain http is an explicit choice) and whether an
  active scan is allowed (`active_allowed`, separate from the scan itself). A row can be switched off (`disabled_at`)
  without losing it.
- **The check.** `target_allowed` is the one rule: the address is parsed (`dast_target`: no IP literal in any spelling,
  no localhost, no user info, only http and https) and compared, normalised, with the Product's enabled rows first and
  the installation's after (exact, then the longest suffix); scheme, port and, for an active scan, `active_allowed`
  must match. It runs when a definition is saved (part A); part B runs it again when a job is queued and when it is
  dispatched. **The application never resolves DNS**: the allow-list says who may be scanned, the runner namespace's
  egress policy says what the network lets through.
- **Audit.** Every change (`dast_scan_host_added`, `_removed`, `_disabled`, `_enabled`) commits together with its audit
  row (`commit_audited_transaction`); a refused or failed write leaves nothing behind.
"""

from __future__ import annotations

import functools
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError

from services import dast_target
from utils.errors import N_, LocalizedError

SCHEMES_HTTPS = 'https'
SCHEMES_BOTH = 'http,https'
SCHEMES = (SCHEMES_HTTPS, SCHEMES_BOTH)
NOTE_MAX_LENGTH = 500

ACTION_ADDED = 'dast_scan_host_added'
ACTION_REMOVED = 'dast_scan_host_removed'
ACTION_DISABLED = 'dast_scan_host_disabled'
ACTION_ENABLED = 'dast_scan_host_enabled'

#: `ActionCapabilityService` names the capability `product.dast_hosts`; the rule itself is `can_manage_product_hosts`.
STAFF_ROLES = ('admin', 'sec_admin')


class DastHostError(LocalizedError):
    """A host row or a target is refused."""
    http_status = 422


class DastHostForbidden(LocalizedError):
    http_status = 403


class DastHostNotFound(LocalizedError):
    http_status = 404


class DastHostConflict(LocalizedError):
    http_status = 409


# ---------------------------------------------------------------------------------------------------------------------
# Authority (owner decision Q1)
# ---------------------------------------------------------------------------------------------------------------------

def _signed_in(user) -> bool:
    return user is not None and bool(getattr(user, 'is_authenticated', False))


def can_manage_product_hosts(user, product_type_id) -> bool:
    """Whether `user` writes the host rows of the Product `product_type_id` (table n_product_type): an admin, a
    sec_admin, or the Product's owner (a grant on the Product or one of its teams; `get_product_access_level`). A
    Product's maintainer, and a Project's owner or maintainer, do not."""
    if not _signed_in(user) or product_type_id is None:
        return False
    if getattr(user, 'role', None) in STAFF_ROLES:
        return True
    from services.access_service import get_product_access_level
    return get_product_access_level(user, product_type_id) == 'owner'


def can_manage_installation_hosts(user) -> bool:
    """Installation-wide rows (exact or suffix) are an admin's: they apply to every Product."""
    return _signed_in(user) and getattr(user, 'role', None) == 'admin'


def _require_scope(user, product_type_id):
    if product_type_id is None:
        if not can_manage_installation_hosts(user):
            raise DastHostForbidden(N_('Only an admin may change the installation-wide DAST hosts.'))
    elif not can_manage_product_hosts(user, product_type_id):
        raise DastHostForbidden(N_("Only the product's owners, an admin or a security admin may change its DAST "
                                   'hosts.'))


# ---------------------------------------------------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------------------------------------------------

def list_product_rows(session, product_type_id) -> list:
    """The Product's own rows (enabled and disabled), by host then port."""
    from models.native import NativeDastScanHost
    return (session.query(NativeDastScanHost).filter(NativeDastScanHost.product_type_id == product_type_id)
            .order_by(NativeDastScanHost.host, NativeDastScanHost.port.asc().nullsfirst(),
                      NativeDastScanHost.id).all())


def list_installation_rows(session) -> list:
    from models.native import NativeDastScanHost
    return (session.query(NativeDastScanHost).filter(NativeDastScanHost.product_type_id.is_(None))
            .order_by(NativeDastScanHost.host, NativeDastScanHost.port.asc().nullsfirst(),
                      NativeDastScanHost.id).all())


def get_row(session, host_id, *, for_update=False):
    from models.native import NativeDastScanHost
    row = None
    if isinstance(host_id, int) and not isinstance(host_id, bool):
        query = session.query(NativeDastScanHost).filter(NativeDastScanHost.id == host_id)
        row = (query.with_for_update() if for_update else query).first()
    if row is None:
        raise DastHostNotFound(N_('DAST host not found.'))
    return row


def suggest_from_rules(session, product_type_id) -> list:
    """The hosts of the Product's DAST routing rules that its list does not name yet, sorted: a host with a rule is
    "ours" in the owner's mind, so the Hosts tab offers it as a one-click add. A rule never adds a row by itself. A rule
    host that cannot be a scan target (an IP literal, localhost, a name with a port) is left out."""
    from models.native import NativeDastRoute, NativeDastScanHost
    listed = {row[0] for row in session.query(NativeDastScanHost.host)
              .filter(NativeDastScanHost.product_type_id == product_type_id).all()}
    names = set()
    for (rule_host,) in session.query(NativeDastRoute.host).filter(NativeDastRoute.product_id == product_type_id).distinct():
        try:
            name = dast_target.normalize_hostname(rule_host)
        except dast_target.TargetRefused:
            continue
        if name not in listed:
            names.add(name)
    return sorted(names)


def row_label(row) -> str:
    """`host` or `host:port`, as the page and the audit rows write it."""
    return row.host if row.port is None else f'{row.host}:{row.port}'


# ---------------------------------------------------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Decision:
    """The answer of `target_allowed`. `reason` is None when allowed, otherwise `invalid` (the address cannot be a
    target: `refusal` says why), `no_host` (no enabled row names the host), `port`, `scheme` or `active` (a row names
    the host but not that port, scheme or an active scan)."""
    allowed: bool
    reason: str | None = None
    target: dast_target.Target | None = None
    row: object | None = None
    refusal: dast_target.TargetRefused | None = None


def _suffix_keys(host) -> list:
    """`*.b.c` and `*.c` for `a.b.c`: the suffix rows that could cover it, longest first."""
    labels = host.split('.')
    return [f"*.{'.'.join(labels[index:])}" for index in range(1, len(labels) - 1)]


def _rank(row, host) -> tuple:
    """Lower is more specific: the Product's exact row, the installation's exact row, then the longest suffix."""
    if row.host == host:
        return (0 if row.product_type_id is not None else 1, 0, row.id)
    return (2, -len(row.host), row.id)


def _port_matches(row, target) -> bool:
    return target.port is None if row.port is None else row.port == target.effective_port


def matching_rows(session, product_type_id, target) -> list:
    """The enabled rows that name `target`'s host, most specific first: the Product's exact rows, the installation's
    exact rows, then installation suffix rows (never a suffix row of a Product: the writer refuses one and a stray row
    is ignored)."""
    from models.native import NativeDastScanHost
    keys = [target.host] + _suffix_keys(target.host)
    owner = NativeDastScanHost.product_type_id.is_(None)
    if product_type_id is not None:
        owner = owner | (NativeDastScanHost.product_type_id == product_type_id)
    rows = (session.query(NativeDastScanHost)
            .filter(NativeDastScanHost.host.in_(keys), NativeDastScanHost.disabled_at.is_(None), owner).all())
    rows = [row for row in rows if row.host == target.host or (row.is_suffix and row.product_type_id is None)]
    return sorted(rows, key=lambda row: _rank(row, target.host))


def target_allowed(session, product_type_id, url, *, mode='passive') -> Decision:
    """Whether the Product `product_type_id` (None: only installation-wide rows count) may scan `url` in `mode`
    (`passive`, or `active`, which also needs the row's `active_allowed`). The first row, most specific first, that
    matches the host, the port, the scheme and the mode wins; when none does the reason is the furthest a row got
    (host, then port, then scheme, then active). Never resolves a name."""
    try:
        target = dast_target.parse_target(url)
    except dast_target.TargetRefused as exc:
        return Decision(False, 'invalid', refusal=exc)
    rows = matching_rows(session, product_type_id, target)
    if not rows:
        return Decision(False, 'no_host', target=target)
    by_port = [row for row in rows if _port_matches(row, target)]
    if not by_port:
        return Decision(False, 'port', target=target, row=rows[0])
    by_scheme = [row for row in by_port if target.scheme in row.scheme_list]
    if not by_scheme:
        return Decision(False, 'scheme', target=target, row=by_port[0])
    if mode == 'active':
        permitted = [row for row in by_scheme if row.active_allowed]
        if not permitted:
            return Decision(False, 'active', target=target, row=by_scheme[0])
        return Decision(True, target=target, row=permitted[0])
    return Decision(True, target=target, row=by_scheme[0])


def assert_target_allowed(session, product_type_id, url, *, mode='passive', product_name=None) -> dast_target.Target:
    """The parsed target, or `DastHostError` with a sentence for the person. A host that is not listed names the Product's
    DAST routing page (Hosts tab), where its owner lists it."""
    decision = target_allowed(session, product_type_id, url, mode=mode)
    if decision.allowed:
        return decision.target
    if decision.reason == 'invalid':
        raise DastHostError(dast_target.REFUSALS[decision.refusal.code], **decision.refusal.params)
    host = decision.target.host
    if decision.reason == 'no_host':
        if product_type_id is None:
            raise DastHostError(N_('The host %(host)s is not on the installation-wide DAST host list. Ask an admin to '
                                   'add it.'), host=host)
        raise DastHostError(N_("The host %(host)s is not on the DAST host list of %(product)s. Ask an owner of the "
                               "product to add it on the Hosts tab of the product's DAST routing page."),
                            host=host, product=product_name or '')
    if decision.reason == 'port':
        raise DastHostError(N_('The host %(host)s is listed, but not for port %(port)s. Ask an owner of the product to '
                               'list that port.'), host=host, port=decision.target.effective_port)
    if decision.reason == 'scheme':
        raise DastHostError(N_('The host %(host)s is listed for https only. Use https, or ask an owner of the product '
                               'to allow plain http for it.'), host=host)
    raise DastHostError(N_('Active scans are not allowed for %(host)s. Ask an owner of the product to allow them for '
                           'it on the Hosts tab.'), host=host)


# ---------------------------------------------------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------------------------------------------------

def _rolls_back(write):
    """A refused or failed write leaves nothing behind in the session."""
    @functools.wraps(write)
    def wrapper(session, *args, **kwargs):
        try:
            return write(session, *args, **kwargs)
        except Exception:
            session.rollback()
            raise
    return wrapper


def _now():
    return datetime.now(timezone.utc)


def _normalize_row_host(host, *, installation) -> str:
    text = host.strip().lower() if isinstance(host, str) else ''
    if not text:
        raise DastHostError(N_('Enter the host name.'))
    if '://' in text or '/' in text or '@' in text or '?' in text or '#' in text or any(c.isspace() for c in text):
        raise DastHostError(N_('Enter the host name only, without a scheme, a path or a port.'))
    suffix = text.startswith('*.')
    if '*' in text[(2 if suffix else 0):]:
        raise DastHostError(N_('A host may start with *. and holds no other wildcard.'))
    if suffix:
        if not installation:
            raise DastHostError(N_('A product lists exact host names; only an admin adds a *. suffix for the whole '
                                   'installation.'))
        base = text[2:]
    else:
        base = text
    try:
        normalized = dast_target.normalize_hostname(base)
    except dast_target.TargetRefused as exc:
        raise DastHostError(dast_target.REFUSALS[exc.code], **exc.params) from None
    if suffix:
        if '.' not in normalized:
            raise DastHostError(N_('A *. suffix needs at least two labels (*.example.com), never a whole top-level '
                                   'domain.'))
        return f'*.{normalized}'
    return normalized


def _normalize_port(port):
    if port is None or (isinstance(port, str) and not port.strip()):
        return None
    if isinstance(port, bool) or not (isinstance(port, int) or (isinstance(port, str) and port.strip().isdigit())):
        raise DastHostError(N_('The port is a number from 1 to 65535, or blank for 80 and 443.'))
    value = int(port)
    if not 1 <= value <= 65535:
        raise DastHostError(N_('The port is a number from 1 to 65535, or blank for 80 and 443.'))
    return value


def _normalize_note(note):
    text = note.strip() if isinstance(note, str) else ''
    if len(text) > NOTE_MAX_LENGTH:
        raise DastHostError(N_('The note is at most %(max)s characters.'), max=NOTE_MAX_LENGTH)
    if any(unicodedata.category(char)[0] == 'C' for char in text):
        raise DastHostError(N_('The note may not hold a line break or another control character.'))
    return text or None


def _commit(session, row, action, actor, detail):
    from utils.audit import commit_audited_transaction
    commit_audited_transaction(action, target_type='dast_scan_host', target_id=str(row.id), detail=detail,
                               session=session, actor=actor)


def _describe(row) -> str:
    owner = 'installation-wide' if row.product_type_id is None else f'product {row.product_type_id}'
    return (f'DAST host {row_label(row)} ({owner}), schemes {row.schemes}, '
            f"active scans {'allowed' if row.active_allowed else 'not allowed'}")


@_rolls_back
def add_host(session, user, *, product_type_id=None, host, port=None, schemes=SCHEMES_HTTPS, active_allowed=False,
             note=None):
    """List a host. `product_type_id` None is an installation-wide row (an admin's, and the only kind that may be a
    `*.example.com` suffix). Normalised (lower case, IDNA), then one row per (owner, host, port): a row that exists is a
    conflict, also when a concurrent writer wins (SQLSTATE 23505; any other integrity error is raised as it is). The row
    and its `dast_scan_host_added` audit row commit together."""
    from models.native import NativeDastScanHost, NativeProduct
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import human_actor
    if product_type_id is not None and session.get(NativeProduct, product_type_id) is None:
        raise DastHostNotFound(N_('Product not found.'))
    _require_scope(user, product_type_id)
    actor = human_actor(user)
    installation = product_type_id is None
    host = _normalize_row_host(host, installation=installation)
    port = _normalize_port(port)
    if schemes not in SCHEMES:
        raise DastHostError(N_('The schemes are https, or http and https.'))
    already = (session.query(NativeDastScanHost.id)
               .filter(NativeDastScanHost.product_type_id.is_(None) if installation
                       else NativeDastScanHost.product_type_id == product_type_id,
                       NativeDastScanHost.host == host,
                       NativeDastScanHost.port.is_(None) if port is None else NativeDastScanHost.port == port)
               .first())
    if already is not None:
        raise DastHostConflict(N_('%(host)s is already on the list with this port.'), host=host)
    row = NativeDastScanHost(product_type_id=product_type_id, host=host, port=port, schemes=schemes,
                             active_allowed=bool(active_allowed), note=_normalize_note(note),
                             created_by_email=actor.email or None, created_at=_now())
    session.add(row)
    try:
        with session.begin_nested():
            session.flush()
    except IntegrityError as exc:
        session.rollback()
        if _is_unique_violation(exc):
            raise DastHostConflict(N_('%(host)s is already on the list with this port.'), host=host) from None
        raise
    _commit(session, row, ACTION_ADDED, actor, _describe(row))
    return row


def _own_row(session, user, host_id):
    row = get_row(session, host_id, for_update=True)
    _require_scope(user, row.product_type_id)
    return row


@_rolls_back
def remove_host(session, user, host_id):
    """Remove a row. A definition that relied on it is refused at its next save, and by part B's job checks."""
    from utils.audit import commit_audited_transaction, human_actor
    row = _own_row(session, user, host_id)
    actor = human_actor(user)
    detail = _describe(row)
    session.delete(row)
    session.flush()
    commit_audited_transaction(ACTION_REMOVED, target_type='dast_scan_host', target_id=str(host_id), detail=detail,
                               session=session, actor=actor)


@_rolls_back
def set_disabled(session, user, host_id, disabled: bool):
    """Switch a row off or on without deleting it. Nothing changes (no audit row) when it is already so."""
    from utils.audit import human_actor
    row = _own_row(session, user, host_id)
    if bool(row.disabled_at) == bool(disabled):
        session.rollback()
        return row
    actor = human_actor(user)
    row.disabled_at = _now() if disabled else None
    session.flush()
    _commit(session, row, ACTION_DISABLED if disabled else ACTION_ENABLED, actor, _describe(row))
    return row
