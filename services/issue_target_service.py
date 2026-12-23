"""
services/issue_target_service.py -- which tracker targets a person may open an issue in (INTG-02 part C, K11).

Before this the issue form took any text as its target, and the issue was opened with the service account's token:
a developer of one project could open an issue, with a finding's details, in any project that account can write to
(H10). K11 (a), organizer 2026-10-04 on the user's "start even if it needs decisions": only targets an administrator
or the project's owner bound; the form takes no free text. The user's decision the same day widened who may type a
target to the security team (`sec_admin`), which sees every finding already and opens issues for other teams.

The binding model (a Project bound to a tracker target, chosen in the Project Settings window) is INTG-05's and
covers all four trackers since its parts B-D (GitHub, Jira Cloud, Azure Boards). What follows is the bridge for a
Project without a binding, built from what administrators and project owners set before it; it stays (D2, D20) and
nothing here guesses a tracker from an address (`registry.detect_tracker_type` was removed in part E, it had no
caller):

- **Bound targets** of a Project, per tracker type:
  - the administrator's mapping for the Project (Settings, project mapping: `project_mapping`, its `project_ref`
    or, for GitLab, `gitlab_path`), for the mapping's tracker type;
  - the repository addresses of the Project's environments (`source_code_management_uri`, set on the
    environment form, by discovery or by the Project's own CI import) on a GitLab connection's host for GitLab
    (INTG-03 part C2: every GitLab connection that takes issues, and the legacy `GITLAB_URL` host), and on
    github.com for GitHub. The name guess `resolve_gitlab_path` falls back to is not a binding.
  For Jira and Azure DevOps the bridge offers the mapping only; their own targets come from a binding.

INTG-05 part A (K16 a, user 2026-10-04): nobody types a target any more. A Project's binding
(`services/issue_binding_service.py`, set in the Project Settings window by an administrator, a `sec_admin` or an
owner of the Project) is its one target; a disabled binding offers none. The rule above is the bridge for a Project
without a binding (D2, D20): its targets are offered as "legacy" until someone binds one. Who may bind is
`issue_binding_service.BINDING_ROLES` / `BINDING_LEVEL` (formerly this module's `FREE_TARGET_ROLES` /
`FREE_TARGET_LEVEL`); `issue_binding_service.default_target` replaces `first_bound`.

The check runs on the server for the single form and for every finding of a bulk action; the forms only reflect it.

Where a new issue goes (INTG-05 part A with INTG-03 part C2) is `creation_decision`, read on the server when the issue
is created (the single form, every queued bulk creation): a Project with a binding goes through the binding's own
connection, on any GitLab host, and the link names it; a disabled binding, or its connection disabled or with Issues
off, is refused. A Project without one keeps C2's rule for the bridge's targets
(`registry.connection_id_for_target`: the connection of the environment repository's host, else the legacy one).

ISSUE-AUTOBIND-01 part A: `resolve_target` / `resolve_targets` are the one answer to "where does this Project's new
issue go", and every reader asks them (the single form, bulk creation, `creation_decision`, `check_target`, the issue
rules' `destinations_for`, the Project Settings section). Precedence, first match wins: (1) the Project's own binding
row; (2) a Product default and (3) an installation default (part C, migration 260: rows of the same table with
`scope_type` `product` / `installation`, `_default_layer_target`); (4) the automatic target, derived from the Project's repository address, only while the switch
`ISSUE_AUTO_TARGET_ENABLED` is on. Layer 4 is computed, never stored: a Project row that exists always wins and a
disabled one stops the resolution (a person switched the Project off on purpose). Part A derives GitLab targets only,
from a saved connection whose Issues are on; the legacy virtual connection is not a source (the link needs a
connection id). Existing `issue_link`s never read the resolution: they name their connection.
"""
import logging
from dataclasses import dataclass, field
from urllib.parse import urlparse

from flask_babel import gettext

from utils.errors import N_

logger = logging.getLogger(__name__)

GITHUB_HOSTS = frozenset({'github.com', 'www.github.com'})

#: Reasons `check_target` gives. `bound` is a target of the bridge (a Project without a binding), `binding` the
#: Project's binding (INTG-05 part A).
ALLOWED_BOUND = 'bound'
ALLOWED_BINDING = 'binding'
#: `creation_decision` / `check_target` for a target a layer other than the Project's own row offers (a Product or
#: installation default, the automatic target); `TargetDecision.layer` names it. `ALLOWED_BINDING` stays the value for
#: the Project's own row, so its readers keep their vocabulary.
ALLOWED_RESOLVED = 'resolved'
REFUSED_UNBOUND = 'unbound'
REFUSED_NO_PROJECT = 'no_project'
#: The Project's binding is disabled, or its connection is disabled or has Issues off: the form offers no target.
REFUSED_DISABLED = 'disabled'
#: `creation_decision` for a Project without a binding: C2's connection rule; whether the target is one of the
#: bridge's is `check_target`'s, which the routes ask before anything is created or queued.
ALLOWED_LEGACY = 'legacy'


@dataclass(frozen=True)
class TargetDecision:
    """`connection_id` is set by `creation_decision` only: the saved connection a new issue goes through, None for the
    legacy rule."""
    allowed: bool
    reason: str
    bound: tuple = ()
    connection_id: int | None = None
    #: The resolution layer that answered (`LAYER_*`), for `ALLOWED_BINDING` / `ALLOWED_RESOLVED`; None otherwise.
    layer: str | None = None
    #: Why the resolution had no target (a `PROBLEM_*` code), carried on the legacy and refused decisions so a rule's
    #: refusal can say it (`issue_creation_service.refusal_of`).
    problem: str | None = None
    #: The binding row that answered (the Project's own, or a default), for the creation's provider fields (Jira's issue
    #: type, labels, ...); None for the automatic target, which takes the model's defaults (§4.6), and for a refusal.
    row: object = field(default=None, compare=False, repr=False)


def _norm(ref):
    return str(ref or '').strip().strip('/').casefold()


def project_id_of_finding(finding_id):
    """The Project (NativeProject id) a finding belongs to, through its test's environment; None when not found."""
    from models import db
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    row = (db.session.query(NativeEnvironment.product_id)
           .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
           .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
           .filter(NativeFinding.id == finding_id).first())
    return row[0] if row else None


def projects_of_findings(finding_ids):
    """{finding id: project id} for `finding_ids`, in one query."""
    from models import db
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    ids = [int(fid) for fid in finding_ids]
    if not ids:
        return {}
    rows = (db.session.query(NativeFinding.id, NativeEnvironment.product_id)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(NativeFinding.id.in_(ids)).all())
    return {fid: pid for fid, pid in rows}


def _repository_addresses(project_id):
    from models import db
    from models.native import NativeEngagement, NativeEnvironment
    addresses = [uri for (uri,) in db.session.query(NativeEnvironment.source_code_management_uri)
                 .filter(NativeEnvironment.product_id == project_id)
                 .order_by(NativeEnvironment.id).all()]
    addresses += [uri for (uri,) in db.session.query(NativeEngagement.source_code_management_uri)
                  .filter(NativeEngagement.product_id == project_id)
                  .order_by(NativeEngagement.id).all()]
    return [a for a in addresses if a]


def repository_addresses(project_id):
    """The repository addresses of Project `project_id`'s environments, in order (empty ones left out)."""
    return _repository_addresses(project_id)


def _gitlab_issue_hosts():
    """The hosts whose repositories are GitLab issue targets (INTG-03 part C2): every GitLab connection that takes
    issues, saved or virtual, and the legacy `GITLAB_URL` host (also when it is written without a scheme, as the host
    checks always read it). Two GitLab instances: the repositories of both are bound, each on its own connection."""
    from services.integrations import connections
    hosts = set()
    for connection in connections.enabled('issues', provider='gitlab'):
        hosts.update(host.lower() for host in connection.hosts)
    legacy = connections.legacy_gitlab_host()
    if legacy:
        saved = connections.saved_by_host(legacy)
        if saved is None or connections.usable(saved, 'issues'):
            hosts.add(legacy.lower())
    return hosts


def connection_for_target(project_id, tracker_type, project_ref):
    """The connection whose host has the repository `project_ref` among Project `project_id`'s environment addresses
    (`connections.for_uri`, `.git` and case aside), or None: a mapping's target, or a target typed by hand, is the
    legacy rule's (`registry.get_tracker`)."""
    from services.integrations import connections
    wanted = _norm(project_ref)
    if not project_id or not wanted:
        return None
    for address in _repository_addresses(project_id):
        found = connections.for_uri(address)
        if found is None:
            continue
        connection, path = found
        if connection.provider == tracker_type and _norm(path) == wanted:
            return connection
    return None


def bound_targets(project_id, tracker_type):
    """The targets bound to Project `project_id` for `tracker_type`, in order, without duplicates."""
    from models import db
    from models.dashboard import ProjectMapping
    from models.native import NativeProject
    tracker_type = tracker_type or 'gitlab'
    if not project_id:
        return []
    found = []

    project = db.session.get(NativeProject, project_id)
    if project is not None:
        mapping = db.session.query(ProjectMapping).filter_by(product_name=project.name).first()
        if mapping is not None and (mapping.tracker_type or 'gitlab') == tracker_type:
            ref = mapping.project_ref or (mapping.gitlab_path if tracker_type == 'gitlab' else None)
            if ref:
                found.append(ref.strip().strip('/'))

    if tracker_type in ('gitlab', 'github'):
        gitlab_hosts = _gitlab_issue_hosts() if tracker_type == 'gitlab' else set()
        for address in _repository_addresses(project_id):
            parsed = urlparse(address)
            host = (parsed.hostname or '').lower()
            path = parsed.path.strip('/')
            if path.endswith('.git'):
                path = path[:-4]
            if not path:
                continue
            if tracker_type == 'gitlab' and host in gitlab_hosts:
                found.append(path)
            elif tracker_type == 'github' and host in GITHUB_HOSTS:
                parts = path.split('/')
                if len(parts) >= 2:
                    found.append('/'.join(parts[:2]))

    unique, seen = [], set()
    for ref in found:
        if _norm(ref) not in seen:
            seen.add(_norm(ref))
            unique.append(ref)
    return unique


# -- the resolution (ISSUE-AUTOBIND-01 part A) -----------------------------------------------------------------------

#: Where the answer came from. The first three are rows of `n_issue_tracker_binding` (a person's choice, `scope_type`
#: `project` | `product` | `installation`); the automatic one is computed.
LAYER_PROJECT = 'project'
LAYER_PRODUCT = 'product'
LAYER_INSTALLATION = 'installation'
LAYER_AUTOMATIC = 'automatic'
LAYER_NONE = 'none'
#: The layers a person set: a row that exists answers alone, and one that offers nothing (disabled, or its connection
#: disabled or with Issues off) stops the resolution (`PROBLEM_DISABLED`): a default must not quietly give way to the
#: repository.
ROW_LAYERS = (LAYER_PROJECT, LAYER_PRODUCT, LAYER_INSTALLATION)

#: Why there is no target, or why the automatic layer could not answer. The Project page, `destinations_for` and the
#: rollout preview share them. `PROBLEM_SWITCHED_OFF` is not a failure: the target is computed and shown, and no
#: reader acts on it (`ResolvedTarget.offered`).
PROBLEM_SWITCHED_OFF = 'switched_off'
PROBLEM_NO_ADDRESS = 'no_repository_address'
PROBLEM_NO_CONNECTION = 'host_without_connection'
PROBLEM_CONNECTION_DISABLED = 'connection_disabled'
PROBLEM_ISSUES_OFF = 'connection_issues_off'
PROBLEM_NOT_AUTOMATIC = 'provider_not_automatic'
PROBLEM_NOT_A_TARGET = 'address_not_a_target'
PROBLEM_AMBIGUOUS = 'ambiguous_addresses'
PROBLEM_DISABLED = 'disabled'
#: A Product's or the installation's default that offers nothing (same code as the Project's own row for the readers
#: that only ask "is there a problem"; the sentence differs).
PROBLEM_DEFAULT_DISABLED = 'default_disabled'

#: The sentence of each problem (English msgids, marked for the catalogue; `problem_sentence` translates).
PROBLEM_MSGID = {
    PROBLEM_SWITCHED_OFF: N_('Automatic targets are off (Settings › Connected features › Automatic issues).'),
    PROBLEM_NO_ADDRESS: N_("None of this project's environments has a repository address."),
    PROBLEM_NO_CONNECTION: N_("The repository's host has no saved connection in Integrations › Connections."),
    PROBLEM_CONNECTION_DISABLED: N_("The connection for the repository's host is disabled."),
    PROBLEM_ISSUES_OFF: N_("Issues are off for the connection of the repository's host."),
    PROBLEM_NOT_AUTOMATIC: N_('Issues are not derived from a repository on this provider yet (GitHub, Azure DevOps: '
                              'a later release).'),
    PROBLEM_NOT_A_TARGET: N_('The repository address does not name a project path.'),
    PROBLEM_AMBIGUOUS: N_("The project's environments name different repositories; bind one."),
    PROBLEM_DISABLED: N_("The project's issue target is disabled, or its connection is disabled or has Issues off."),
    PROBLEM_DEFAULT_DISABLED: N_('The default issue target this project inherits is disabled, or its connection is '
                                 'disabled or has Issues off.'),
}

AUTO_TARGET_SETTING = 'ISSUE_AUTO_TARGET_ENABLED'


def problem_sentence(code):
    """The sentence of problem `code` in the reader's language; '' for an unknown code."""
    msgid = PROBLEM_MSGID.get(code)
    return gettext(msgid) if msgid else ''


@dataclass(frozen=True)
class ResolvedTarget:
    """The answer of `resolve_target`: where a Project's new issue goes, and which layer said so.

    `target` is an `issue_binding_service.IssueTarget` whose `source` is the layer. It is also set while the automatic
    layer is switched off (`problem == PROBLEM_SWITCHED_OFF`), so the page can say what would happen; every reader that
    acts asks `offered()`, never `target`. `row` is the binding row the layer came from (None for the automatic
    layer); `address` the repository address the automatic layer read; `candidates` the addresses of an
    `ambiguous_addresses` answer."""
    layer: str
    target: object = None
    problem: str | None = None
    row: object = None
    address: str | None = None
    candidates: tuple = ()

    def offered(self):
        """The target a reader may act on, or None."""
        return self.target if self.problem is None else None


def auto_target_enabled(settings=None):
    """The switch `ISSUE_AUTO_TARGET_ENABLED` (default off): layer 4 only. One that cannot be read is off."""
    try:
        if settings is None:
            from flask import current_app
            settings = current_app.config.get('SETTINGS_SERVICE')
        if settings is None:
            from services.settings_service import SettingsService
            settings = SettingsService()
        return bool(settings.get_bool(AUTO_TARGET_SETTING, False))
    except Exception:
        logger.warning('Automatic issue targets: the switch could not be read; treated as off.', exc_info=True)
        return False


def _addresses_of(project_ids):
    """{project id: [repository address, ...]} for `project_ids`: environments in id order, then the legacy
    engagements, empty ones left out. Two statements for any number of Projects."""
    from models import db
    from models.native import NativeEngagement, NativeEnvironment
    found = {pid: [] for pid in project_ids}
    if not found:
        return found
    for pid, uri in (db.session.query(NativeEnvironment.product_id, NativeEnvironment.source_code_management_uri)
                     .filter(NativeEnvironment.product_id.in_(list(found)))
                     .order_by(NativeEnvironment.id).all()):
        if uri:
            found[pid].append(uri)
    for pid, uri in (db.session.query(NativeEngagement.product_id, NativeEngagement.source_code_management_uri)
                     .filter(NativeEngagement.product_id.in_(list(found)))
                     .order_by(NativeEngagement.id).all()):
        if uri:
            found[pid].append(uri)
    return found


#: Public for the rollout preview (ISSUE-AUTOBIND-01 part B), which shows every Project's addresses.
addresses_of = _addresses_of


def _connection_port(connection):
    from services.integrations.connections import _origin_of
    origin = _origin_of(connection.web_url)
    return origin[2] if origin else None


def _automatic_pair(address, hosts):
    """(connection, cleaned path, None) when `address` names a GitLab project on a saved connection that takes issues,
    else (None, None, problem code). `hosts` memoises the connection of each host for one resolution."""
    from services import issue_binding_service as bindings
    from services.integrations import connections
    from services.integrations.urls import try_repository_ref
    ref = try_repository_ref(address)
    if ref is None:
        return None, None, PROBLEM_NOT_A_TARGET
    if ref.host not in hosts:
        hosts[ref.host] = connections.by_host(ref.host)
    connection = hosts[ref.host]
    # D17: a binding never names the legacy virtual connection (`issue_link.connection_id` needs an id), so a host only
    # the legacy GitLab settings serve is a host without a saved connection.
    if connection is None or getattr(connection, 'legacy', True):
        return None, None, PROBLEM_NO_CONNECTION
    if connection.provider != 'gitlab':
        return None, None, PROBLEM_NOT_AUTOMATIC
    if not connection.enabled:
        return None, None, PROBLEM_CONNECTION_DISABLED
    if not connection.issues_enabled:
        return None, None, PROBLEM_ISSUES_OFF
    if not bindings.takes_issues(connection):
        return None, None, PROBLEM_NOT_AUTOMATIC
    # `for_uri` matches by host; the connection's own address carries its port. An explicit port that differs is
    # another service on the same host.
    if ref.port is not None and ref.port != _connection_port(connection):
        return None, None, PROBLEM_NO_CONNECTION
    try:
        path = bindings.clean_target_ref('gitlab', ref.path)
    except bindings.BindingInputError:
        return None, None, PROBLEM_NOT_A_TARGET
    return connection, path, None


def _automatic(addresses, hosts, enabled):
    """The automatic layer for one Project's `addresses`: a `ResolvedTarget` of `LAYER_AUTOMATIC` or `LAYER_NONE`.
    Several addresses naming different repositories are ambiguous (none is chosen). Nothing is stored and no tracker
    is asked."""
    from services import issue_binding_service as bindings
    if not addresses:
        return ResolvedTarget(LAYER_NONE, problem=PROBLEM_NO_ADDRESS)
    kept, first_problem = {}, None
    for address in addresses:
        connection, path, problem = _automatic_pair(address, hosts)
        if problem is not None:
            first_problem = first_problem or problem
            continue
        kept.setdefault((connection.id, path.casefold()), (connection, path, address))
    if len(kept) > 1:
        return ResolvedTarget(LAYER_NONE, problem=PROBLEM_AMBIGUOUS,
                              candidates=tuple(address for _c, _p, address in kept.values()))
    if not kept:
        return ResolvedTarget(LAYER_NONE, problem=first_problem or PROBLEM_NO_ADDRESS, address=addresses[0])
    connection, path, address = next(iter(kept.values()))
    target = bindings.IssueTarget('gitlab', path, LAYER_AUTOMATIC, connection, None)
    return ResolvedTarget(LAYER_AUTOMATIC, target, None if enabled else PROBLEM_SWITCHED_OFF, address=address)


def _row_answer(row, layer):
    """The answer of a binding row of `layer`: its target, or (a row that offers nothing) the problem that stops the
    resolution there."""
    from services import issue_binding_service as bindings
    target = bindings.target_of(row)
    if target is not None:
        return ResolvedTarget(layer, target, row=row)
    return ResolvedTarget(layer, problem=PROBLEM_DISABLED if layer == LAYER_PROJECT else PROBLEM_DEFAULT_DISABLED,
                          row=row)


def _binding_rows(pids):
    """(project rows {project id: row}, product rows {product id: row}, the installation row or None) that can apply to
    Projects `pids`: one statement for all three scopes, and a second (only when a Product default exists) for the
    Product of each Project. Nothing here grows with the number of Projects."""
    from sqlalchemy import and_, or_, select
    from models import db
    from models.native import NativeIssueTrackerBinding as Binding, NativeProject
    from services.issue_binding_service import SCOPE_INSTALLATION, SCOPE_PRODUCT, SCOPE_PROJECT
    products = select(NativeProject.prod_type_id).where(NativeProject.id.in_(pids))
    rows = (db.session.query(Binding)
            .filter(or_(and_(Binding.scope_type == SCOPE_PROJECT, Binding.project_id.in_(pids)),
                        and_(Binding.scope_type == SCOPE_PRODUCT, Binding.product_type_id.in_(products)),
                        Binding.scope_type == SCOPE_INSTALLATION)).all())
    own = {row.project_id: row for row in rows if row.scope_type == SCOPE_PROJECT}
    by_product = {row.product_type_id: row for row in rows if row.scope_type == SCOPE_PRODUCT}
    installation = next((row for row in rows if row.scope_type == SCOPE_INSTALLATION), None)
    return own, by_product, installation


def _products_of(project_ids):
    """{project id: Product id} for `project_ids`: one statement."""
    from models import db
    from models.native import NativeProject
    return dict(db.session.query(NativeProject.id, NativeProject.prod_type_id)
                .filter(NativeProject.id.in_(list(project_ids))).all())


def resolve_targets(project_ids, *, preview=True, ignore_own=False, hosts=None):
    """{project id: ResolvedTarget} for every id in `project_ids`, by the order in the module docstring: the Project's
    own row, the default of its Product, the installation's default, then the repository's automatic target. A row that
    exists answers alone; one that offers nothing stops the resolution there. The rows of all three scopes are read in
    one statement for all the Projects (a second only to find the Product of the Projects without a row of their own,
    and only while a Product default exists); the addresses of the Projects that no row answers are read in two
    statements for all of them, and the connection of each distinct host once. Nothing is written.

    `preview=True` (the page, the rollout preview) computes the automatic layer while its switch is off and says so
    (`switched_off`). A reader that acts (`creation_decision`, `check_target`, `destinations_for`) passes
    `preview=False`: with the switch off it reads no address and answers `LAYER_NONE` / `switched_off`.

    `ignore_own=True` (ISSUE-AUTOBIND-01 part D, the owner's picker) answers "what would this Project use without a row
    of its own": the Projects' own rows are left out of the reading, so the Product default, the installation default
    or the repository answers.

    `hosts` (ISSUE-AUTOBIND-01 part D) is the memo of the connection of each host; a caller that reads more of them
    afterwards (the preview's off-list mark) passes its own so a host is looked up once for both."""
    pids = list(dict.fromkeys(int(pid) for pid in project_ids if pid))
    if not pids:
        return {}
    own, by_product, installation = _binding_rows(pids)
    if ignore_own:
        own = {}
    resolved, open_ids = {}, []
    for pid in pids:
        row = own.get(pid)
        if row is None:
            open_ids.append(pid)
            continue
        resolved[pid] = _row_answer(row, LAYER_PROJECT)
    if open_ids:
        product_of = _products_of(open_ids) if by_product else {}
        still_open = []
        for pid in open_ids:
            inherited = by_product.get(product_of.get(pid))
            if inherited is not None:
                resolved[pid] = _row_answer(inherited, LAYER_PRODUCT)
            elif installation is not None:
                resolved[pid] = _row_answer(installation, LAYER_INSTALLATION)
            else:
                still_open.append(pid)
        if still_open:
            enabled = auto_target_enabled()
            addresses = _addresses_of(still_open) if enabled or preview else {}
            hosts = {} if hosts is None else hosts
            for pid in still_open:
                if not enabled and not preview:
                    resolved[pid] = ResolvedTarget(LAYER_NONE, problem=PROBLEM_SWITCHED_OFF)
                else:
                    resolved[pid] = _automatic(addresses[pid], hosts, enabled)
    return resolved


def resolve_target(project_id, *, preview=True, ignore_own=False):
    """Where Project `project_id`'s new issue goes: a `ResolvedTarget` (`LAYER_NONE` with the first problem met when
    nowhere). A falsy id is `LAYER_NONE`. `preview`, `ignore_own`: see `resolve_targets`."""
    if not project_id:
        return ResolvedTarget(LAYER_NONE, problem=PROBLEM_NO_ADDRESS)
    return resolve_targets([project_id], preview=preview, ignore_own=ignore_own)[int(project_id)]


def repository_pair(addresses, hosts=None):
    """(connection, cleaned path, address) of the repository the `addresses` name, or None: the automatic layer's
    answer without the switch, the rows or the layers (ISSUE-AUTOBIND-01 part D). A Project's own repository is
    implicitly approved for its owner, and the preview needs it to tell a Project row on the repository (fine) from one
    on a target nobody approved. `hosts` memoises the connection of each host (`resolve_targets`' memo)."""
    resolved = _automatic(list(addresses or ()), {} if hosts is None else hosts, True)
    if resolved.layer != LAYER_AUTOMATIC or resolved.target is None:
        return None
    return resolved.target.connection, resolved.target.ref, resolved.address


def repository_target(project_id):
    """`repository_pair` of Project `project_id`'s own addresses (two statements), or None."""
    if not project_id:
        return None
    return repository_pair(_addresses_of([int(project_id)])[int(project_id)])


def _resolved_decision(resolved, tracker_type, project_ref):
    """What a resolution answers for a creation in `project_ref` on `tracker_type`: its one target only, through that
    target's connection. `None` when the resolution offers nothing and the Project has no row of its own (the legacy
    bridge's rule then applies); a Project row that offers nothing is `REFUSED_DISABLED` (a person switched it off)."""
    if resolved.layer in ROW_LAYERS and resolved.target is None:
        return TargetDecision(False, REFUSED_DISABLED, (resolved.row.target_ref,), layer=resolved.layer,
                              problem=resolved.problem)
    target = resolved.offered()
    if target is None:
        return None
    bound = (target.ref,)
    if (tracker_type or 'gitlab') != target.tracker_type or _norm(project_ref) != _norm(target.ref):
        return TargetDecision(False, REFUSED_UNBOUND, bound, layer=resolved.layer)
    reason = ALLOWED_BINDING if resolved.layer == LAYER_PROJECT else ALLOWED_RESOLVED
    return TargetDecision(True, reason, bound, target.connection.id, layer=resolved.layer, row=resolved.row)


def check_target(user, project_id, tracker_type, project_ref) -> TargetDecision:
    """Whether an issue for a finding of Project `project_id` may be opened in `project_ref` on `tracker_type`: the
    Project's resolved target when it has one (INTG-05 part A; ISSUE-AUTOBIND-01), else one of the bridge's targets.
    Nobody may type another (K16 a); `user` is kept for the callers."""
    if not project_id:
        return TargetDecision(False, REFUSED_NO_PROJECT)
    decision = _resolved_decision(resolve_target(project_id, preview=False), tracker_type, project_ref)
    if decision is not None:
        return decision
    bound = tuple(bound_targets(project_id, tracker_type))
    if bound and _norm(project_ref) in {_norm(ref) for ref in bound}:
        return TargetDecision(True, ALLOWED_BOUND, bound)
    return TargetDecision(False, REFUSED_UNBOUND, bound)


def creation_decision(project_id, tracker_type, project_ref) -> TargetDecision:
    """Where a new issue for a finding of Project `project_id` goes, read on the server when it is created (the single
    form, each queued bulk creation, a rule's delivery); nothing the form sent names the connection.

    A Project with a resolved target (its own binding, a default, or the automatic one while its switch is on): that
    target only, through its connection (`connection_id`, the saved connection the registry builds and the link
    names), refused as `check_target` refuses (`disabled`, `unbound`). The resolution wins over the
    environment-host derivation. Without one: allowed (`legacy`), through the connection C2 derives for the target
    (`registry.connection_id_for_target`; None is the legacy rule); `problem` says why there was none."""
    from services.issue_tracker import registry
    tracker_type = tracker_type or 'gitlab'
    resolved = resolve_target(project_id, preview=False)
    decision = _resolved_decision(resolved, tracker_type, project_ref)
    if decision is not None:
        return decision
    return TargetDecision(True, ALLOWED_LEGACY,
                          connection_id=registry.connection_id_for_target(tracker_type, project_id, project_ref),
                          problem=resolved.problem)


#: `creation_blockers`: why a Project has nowhere to create an issue. `NO_TARGET`: its binding is disabled, or its
#: connection is disabled or has Issues off. `MISSING_GITLAB_TOKEN` (the code the capability always gave): no binding
#: and the legacy bridge has no usable tracker, the legacy GitLab token being the one that is missing.
BLOCKED_NO_TARGET = 'no_issue_target'
BLOCKED_MISSING_GITLAB_TOKEN = 'missing_gitlab_token'


def _legacy_bridge_usable(project_id):
    """Whether a Project without a binding has a bridge target on a tracker that can take it although the legacy
    GitLab token is empty: a repository of a saved GitLab connection that takes issues, or a mapping or address target
    of GitHub, Jira or Azure DevOps with an enabled connection (saved, or the legacy settings') that takes issues.
    No request to a tracker."""
    from services.integrations import connections
    from services.issue_tracker import registry
    for ref in bound_targets(project_id, 'gitlab'):
        if registry.connection_id_for_target('gitlab', project_id, ref) is not None:
            return True
    for tracker_type in ('github', 'jira', 'azure_devops'):
        if connections.enabled('issues', provider=tracker_type) and bound_targets(project_id, tracker_type):
            return True
    return False


def creation_blockers(project_ids):
    """{project id: None | reason} for whether an issue can be created for a finding of each Project, by the rule
    `creation_decision` applies on the server, without a request to a tracker (the capability runs on every page).

    A Project with a binding: allowed when the binding is enabled and its connection is enabled with Issues on
    (`issue_binding_service.target_of`), else `no_issue_target`. A Project without one but with an automatic target
    (the switch on, `resolve_targets`) is allowed. Otherwise the legacy rule: allowed when the legacy GitLab token is
    set (as before INTG-05), else when `_legacy_bridge_usable`, else `missing_gitlab_token`. The resolution is
    batched, the token read once; the bridge is read only for a Project that has no target and no legacy token."""
    from utils.auth import get_gitlab_token
    pids = list(dict.fromkeys(pid for pid in project_ids if pid))
    if not pids:
        return {}
    resolved = resolve_targets(pids, preview=False)
    has_token = None
    blockers = {}
    for pid in pids:
        answer = resolved[int(pid)]
        if answer.layer in ROW_LAYERS or answer.offered() is not None:
            blockers[pid] = None if answer.offered() is not None else BLOCKED_NO_TARGET
            continue
        if has_token is None:
            has_token = bool(get_gitlab_token())
        if has_token or _legacy_bridge_usable(pid):
            blockers[pid] = None
        else:
            blockers[pid] = BLOCKED_MISSING_GITLAB_TOKEN
    return blockers


def form_targets(user, project_id, tracker_types):
    """What the issue form offers (INTG-05 part A): {'state', 'target', 'legacy', 'binding', 'may_bind', 'layer'}.

    `state` is `binding` (the resolved target, `target`: the Project's own binding, or the automatic target of
    ISSUE-AUTOBIND-01, `layer` says which), `disabled` (a disabled binding, or its connection disabled or with Issues
    off: nothing), `legacy` (no target: the bridge's targets of the configured trackers, `legacy`) or `none`.
    `binding` is the Project's own row, None when the target is automatic."""
    from services import issue_binding_service as bindings
    resolved = resolve_target(project_id, preview=False) if project_id else ResolvedTarget(LAYER_NONE)
    target = resolved.offered()
    has_row = resolved.layer in ROW_LAYERS
    legacy = [] if has_row or target is not None or not project_id else bindings.legacy_targets(project_id,
                                                                                                tracker_types)
    if target is not None:
        state = 'binding'
    elif has_row:
        state = 'disabled'
    else:
        state = 'legacy' if legacy else 'none'
    return {'state': state, 'target': target, 'legacy': legacy,
            'binding': resolved.row if resolved.layer == LAYER_PROJECT else None,
            'may_bind': bindings.may_bind(user, project_id), 'layer': resolved.layer}
