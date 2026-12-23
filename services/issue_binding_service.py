"""services/issue_binding_service.py -- where a Project's issues are opened: its tracker binding (INTG-05 part A).

A binding (`models.native.NativeIssueTrackerBinding`, migration 206) is one saved connection (Integrations › Connections)
and one target on it: a GitLab `group/project` in part A, a GitHub repository, a Jira project or an Azure DevOps
project when parts B-D open those providers. The issue form offers the binding's target and nothing else (K16 a, user
2026-10-04); there is no free-text target any more.

- **Who binds (K11, K18 b):** administrators, the security team (`sec_admin`) and the Project's owners
  (`BINDING_ROLES`, `BINDING_LEVEL`). The Project Settings window opens for maintainers too; they see the target read
  only. Every write is audited (`issue_binding_create|update|delete|validate`, target `issue_tracker_binding`).
- **Validation at save time (D4):** the tracker is asked whether the target exists and takes issues. A definite
  refusal (`BLOCKING`: the target is missing, refuses issues, or refuses this connection) blocks the save; a tracker
  that could not be asked (no answer, a rate limit, a rejected credential) saves the target with a warning, which the
  section shows with a button to try again.
- **The bridge (D2, D20):** a Project without a binding keeps INTG-02's interim targets
  (`issue_target_service.bound_targets`: the project mapping, the environments' repository addresses) until someone
  binds one; the form marks them "legacy". `convert_mapping` turns a project mapping into a binding (validated first;
  the mapping row stays, its readers are unchanged). No migration copies anything.
- **Existing issue links never read the binding (D19):** sync, comments, due dates and read-back follow the link's own
  tracker type, target and connection (`issue_link.connection_id`; NULL is the legacy rule). A binding only decides
  where the next new issue goes.
- **GitHub (part B):** a GitHub connection with Issues on can be bound too. Validation reads the repository: a public
  one is refused (K10), a repository with Issues off or archived is refused, and an account without push access saves
  with a warning (GitHub drops labels and assignees silently then). The binding's extra labels go with every issue.
- **Jira Cloud (part C):** a Jira connection with Issues on can be bound to a project key. Validation reads the
  project, its creatable issue types (createmeta) and the chosen type's fields: a missing project, a type that is not
  there, and a type that requires a field this application cannot fill are refused; a severity whose priority the
  project does not have sends no priority, and a project with security levels but none chosen saves with a warning.
  The project's statuses by category (`/project/{key}/statuses`) are shown; transitions need an issue (INTG-06). The
  binding keeps the issue type, the security level and the priorities that differ from the default (K15).
- **Jira workflow policy (INTG-06 part A, D1, D9):** a Jira binding's `state_names['jira']` holds how its issues close
  and reopen (`jira_workflow.Policy`: the category or a named transition, resolution names per close reason, values
  for other required fields, several steps on or off, a reference issue). `save_jira_policy` validates and stores it
  (audited, only what differs from the default); the adapter reads it from the binding of the closing
  link's own Project, by connection and project key (`jira_policy_for`; never another Project's binding of the same
  key, SEC-082b L10). With a reference issue, validation adds a dry run (`check_workflow`): the issue's transitions
  are read and the close and reopen paths shown, nothing is posted.
- **Azure Boards (part D):** an Azure DevOps connection with Issues on (Services or Server) can be bound to a project
  name. Validation reads the project, its work item types and the chosen type's states, then asks Azure DevOps to
  check a create without saving it (`validateOnly`): a missing project, a type the project does not have, and an area
  or iteration path it refuses block the save; a type without a Priority field saves with a warning (no priority is
  sent), and so does a binding without an area path (K10: the work items are then visible to everyone who sees the
  project). The binding keeps the work item type, the area and iteration paths and the state names validation read
  (`state_names['azure_devops']`: close, reopen, the closed states, whether to send a priority), which the adapter
  reads back by connection and project, from the link's own Project's binding (`ado_state_names_for`).
- **Defaults (ISSUE-AUTOBIND-01 part C, migration 260):** the same table also holds a Product's default and the
  installation's (`scope_type` `product` | `installation`, `project_id` NULL). They are written by administrators and
  `sec_admin` only (`DEFAULT_ROLES`), through `save_binding(..., scope=)`, the one save path of every scope. A reader that
  means a Project's own row filters `scope_type = 'project'` (`binding_for`); which row answers for a Project is
  `issue_target_service.resolve_target`, never a query of this table by hand.
- **Where a new issue goes (with INTG-03 part C2):** through the binding's own connection, on any GitLab host. The
  binding is read again on the server when the issue is created (`issue_target_service.creation_decision`), and the
  link names that connection. The binding wins over C2's environment-host derivation
  (`registry.connection_id_for_target`), which stays for the bridge's targets.
"""
import logging
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask_babel import lazy_gettext
from sqlalchemy.exc import IntegrityError

from services.integrations import errors
from services.integrations.scopes import gitlab_access_level
from utils.errors import AdminInputError, N_

#: The value a priority select sends for "no priority" (Jira, K15: the project's own default applies).
NO_PRIORITY = '-'
#: A Jira issue type or security level id: digits (createmeta's ids), at most the column's 50.
_JIRA_ID = re.compile(r'^\d{1,50}$')
#: A Jira issue key, with its project key: the reference issue must be an issue of the target project (SEC-082b L11).
_JIRA_ISSUE_KEY = re.compile(r'^([A-Z][A-Z0-9_]+)-\d+$')
#: A Jira priority name as the binding stores it.
PRIORITY_NAME_MAX_LEN = 100

logger = logging.getLogger(__name__)

#: The roles that may bind a target in any Project (K11, user 2026-10-04: the security team too).
BINDING_ROLES = frozenset({'admin', 'sec_admin'})
#: The Project access level that may bind its target.
BINDING_LEVEL = 'owner'
#: ISSUE-AUTOBIND-01 part C (owner Q2 a): who sets a Product's or the installation's default issue target. Not the
#: Project's owners: one default routes the details of every Project it covers to one board, the weight of approving a
#: target.
DEFAULT_ROLES = frozenset({'admin', 'sec_admin'})
SCOPE_PROJECT = 'project'
SCOPE_PRODUCT = 'product'
SCOPE_INSTALLATION = 'installation'
SCOPES = (SCOPE_PROJECT, SCOPE_PRODUCT, SCOPE_INSTALLATION)

AUDIT_TARGET = 'issue_tracker_binding'
VALIDATE_LOG_TAG = 'ISSUE_BINDING_VALIDATE'

#: Validation outcomes that block saving (D4): the tracker answered, and its answer is that the target cannot take
#: these issues. `forbidden` is one of them: the tracker refused this connection's account for this target.
BLOCKING = frozenset({errors.TARGET_MISSING, errors.TARGET_REFUSED, errors.REJECTED, errors.FORBIDDEN})

#: What a target looks like per provider (plan §3.8). Checked before anything is asked; sent URL-encoded.
_PATH_TARGET = re.compile(r'^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$')
TARGET_PATTERNS = {
    'gitlab': _PATH_TARGET,
    'github': re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
    'jira': re.compile(r'^[A-Z][A-Z0-9_]+$'),
    # SEC-082b I4: not `.` or `..` (dots only): `/./_apis/...` normalises to the organization level.
    'azure_devops': re.compile(r'^(?!\.+$)[^\x00-\x1f\x7f/\\]{1,64}$'),
}
TARGET_MAX_LEN = 500

#: GitLab's Reporter access level: the least that closes and reopens an issue.
GITLAB_REPORTER = 20

#: How many project mappings one "Convert all" click converts: each is validated with one request to the tracker.
CONVERT_ALL_BATCH = 25

#: What the section and the form say about a validation (`TargetValidation.reason`), in the reader's language.
REASON_TEXT = {
    'ok': lazy_gettext('The target exists and takes issues.'),
    'target_missing': lazy_gettext("The tracker could not find this target, or the connection's account cannot "
                                   "see it."),
    'issues_disabled': lazy_gettext('Issues are turned off in this project.'),
    'not_the_api': lazy_gettext("The connection answered, but not with the tracker's API: check the connection's "
                                "address in Integrations › Connections."),
    'forbidden': lazy_gettext("The tracker refused the connection's account access to this target."),
    'reference_other_project': lazy_gettext("The reference issue must be an issue of this target's Jira project: "
                                            'its key starts with the target key. Choose one of this project, or '
                                            'leave the reference issue empty.'),
    'auth': lazy_gettext("The tracker rejected the connection's credential: check it in Integrations › Connections. "
                         "The target was saved without being checked."),
    'not_configured': lazy_gettext('The connection has no credential: set it in Integrations › Connections. The target '
                                   'was saved without being checked.'),
    'transient': lazy_gettext('The tracker could not be reached, so the target was not checked. Validate again '
                              'later.'),
    'rate_limited': lazy_gettext('The tracker asked to slow down, so the target was not checked. Validate again '
                                 'later.'),
    'rejected': lazy_gettext('The tracker refused the request for this target.'),
    'unsupported': lazy_gettext('Targets of this provider cannot be checked yet.'),
    'unknown': lazy_gettext('The tracker gave an answer that could not be read.'),
    # INTG-05 part B: GitHub.
    'public_repository': lazy_gettext("This is a public repository: an issue with a finding's details would be "
                                      "readable by anyone, so it cannot be bound."),
    'visibility_unknown': lazy_gettext("GitHub's answer did not say whether the repository is private, so it cannot "
                                       "be bound."),
    'repository_issues_disabled': lazy_gettext('Issues are turned off in this repository.'),
    'archived': lazy_gettext('The repository is archived: GitHub takes no new issues in it.'),
    'app_token': lazy_gettext('The GitHub App could not get a token for this repository: check that it is installed '
                              'on it and has the Issues permission.'),
    # INTG-05 part C: Jira.
    'issue_type_missing': lazy_gettext('The chosen issue type cannot be created in this Jira project by the '
                                       "connection's account."),
    'no_issue_type': lazy_gettext("The connection's account cannot create any issue type in this Jira project."),
    'issue_type_fields': lazy_gettext('This issue type requires a field this application cannot fill, so its issues '
                                      'cannot be created from here. Choose another type.'),
    'security_level_missing': lazy_gettext('The chosen security level is not offered for this issue type.'),
    # INTG-05 part D: Azure Boards.
    'work_item_type_missing': lazy_gettext('This Azure DevOps project has no such work item type.'),
    'no_work_item_type': lazy_gettext('This Azure DevOps project has neither a Bug nor an Issue work item type: choose '
                                      'the type its bugs are.'),
    'area_path_invalid': lazy_gettext('Azure DevOps refused the area path: it is not one of this project\'s areas.'),
    'iteration_path_invalid': lazy_gettext('Azure DevOps refused the iteration path: it is not one of this '
                                           "project's iterations."),
    'work_item_refused': lazy_gettext('Azure DevOps refused a test work item with these fields (nothing was '
                                      'created): check the work item type and the paths.'),
}

WARNING_TEXT = {
    'low_access': lazy_gettext("The connection's account does not have the Reporter role in this project: it may "
                               "not see the confidential issues it opens and cannot update their due date, and it "
                               "may not be able to close or reopen them. Add the account to the project or its group "
                               "as Reporter."),
    'no_push': lazy_gettext("The connection's account has no push access to this repository: GitHub opens the "
                            "issues, but drops their labels and assignee without saying so."),
    # INTG-05 part C: Jira.
    'priority_missing': lazy_gettext('The project has no priority of that name for some severities: their issues are '
                                     "opened without a priority (the project's default applies)."),
    'priority_not_on_screen': lazy_gettext('Priority is not on this issue type\'s create screen: issues are opened '
                                           'without one.'),
    'no_security_level': lazy_gettext('No security level is chosen: the issues are visible to everyone with Browse '
                                      'Projects permission in this project.'),
    'no_done_status': lazy_gettext('This issue type has no status in the Done category: its issues cannot be closed '
                                   'from here.'),
    # INTG-06 part D: a Data Center below the support floor (`JIRA_DC_WARN_BELOW`); it informs, it never blocks.
    'jira_version_old': lazy_gettext("This Jira Data Center is older than Jira Data Center 10.3: Atlassian's support "
                                     'for it has ended or ends soon. The connection works.'),
    # INTG-06 part A: the workflow check with a reference issue (D9). None of them blocks saving.
    'no_reference_issue': lazy_gettext('No reference issue is set: the close and reopen path is checked when the '
                                       'first issue closes.'),
    'reference_missing': lazy_gettext("Jira could not find the reference issue, or the connection's account cannot "
                                      'see it.'),
    'reference_other_type': lazy_gettext('The reference issue is of another issue type: its transitions may differ '
                                         'from those of the issues opened from here.'),
    'workflow_not_read': lazy_gettext("The reference issue's transitions could not be read, so the workflow was not "
                                      'checked. Check again later.'),
    'close_not_read': lazy_gettext('The reference issue is already in the Done category, so the close path cannot be '
                                   'read from it.'),
    'reopen_not_read': lazy_gettext('The reference issue is not in the Done category, so the reopen path cannot be '
                                    'read from it.'),
    'close_no_transition': lazy_gettext('Jira offers no transition into the Done category from the reference '
                                        "issue's status: its issues cannot be closed from here."),
    'close_hidden': lazy_gettext("A workflow condition hides the transition into Done from the connection's "
                                 'account.'),
    'close_no_permission': lazy_gettext("Jira lists no transition at all: the connection's account may lack the "
                                        'Transition issues permission.'),
    'close_fields_missing': lazy_gettext('Closing requires a field nothing fills: set its value in the workflow '
                                         'settings, or closes will fail.'),
    'reopen_no_transition': lazy_gettext('Jira offers no transition out of the Done category from the reference '
                                         "issue's status: its issues cannot be reopened from here."),
    'reopen_fields_missing': lazy_gettext('Reopening requires a field nothing fills: set its value in the workflow '
                                          'settings, or reopens will fail.'),
    'resolution_missing': lazy_gettext('The project has none of the resolution names for some close reasons: closing '
                                       'for them fails until a resolution is chosen.'),
    'policy_transition_unavailable': lazy_gettext('The chosen transition is not offered for the reference issue: the '
                                                  'status category chooses one instead.'),
    # INTG-05 part D: Azure Boards.
    'no_area_path': lazy_gettext('No area path is chosen: the work items go to the project\'s root area, visible to '
                                 'everyone who can see the project.'),
    'priority_not_in_type': lazy_gettext('This work item type has no Priority field: work items are opened without '
                                         'one.'),
    'no_completed_state': lazy_gettext('This work item type has no state in the Completed category: its work items '
                                       'cannot be closed from here.'),
}

#: INTG-06 part A: why a workflow policy cannot be saved (`jira_workflow.PolicyError.code`).
POLICY_ERROR_TEXT = {
    'shape': N_('The workflow settings could not be read.'),
    'mode': N_('A close or reopen rule is either the status category or a chosen transition.'),
    'transition': N_('A chosen transition is named by the id or the name Jira gives.'),
    'reason': N_('Resolutions are chosen for the close reasons only.'),
    'resolution': N_('A resolution is a name from the list Jira gives.'),
    'field_id': N_('A field is named by its Jira id, such as customfield_10432.'),
    'field_kind': N_('This application fills text, number, option, list and user fields only.'),
    'field_value': N_('The value of %(field)s does not fit its field.'),
    'too_many_fields': N_('At most %(max)s fields can be set.'),
    'multi_step': N_('Several steps is either on or off.'),
    'reference_issue': N_('The reference issue is an issue key, such as SEC-123.'),
}

#: INTG-06 part A3: the sentence for a policy value outside the list Jira gave; at most `OFFERED_SHOWN` names are listed.
FIELD_NOT_OFFERED = N_('%(field)s does not offer "%(value)s". Jira lists: %(offered)s.')
OFFERED_SHOWN = 10

#: The binding's extra labels (the `labels` column, comma separated): added to the fixed four on every issue. GitHub's
#: label names are at most 50 characters; the column holds 500.
LABEL_MAX_LEN = 50
LABELS_MAX = 10
LABELS_COLUMN_MAX = 500
#: The providers whose binding form offers extra labels (the adapters that send labels the binding adds; Azure Boards
#: sends them as tags, INTG-05 part D).
LABEL_PROVIDERS = frozenset({'github', 'jira', 'azure_devops'})
#: Azure Boards (INTG-05 part D): a work item type name, and an area or iteration path, as the binding stores them
#: (the columns hold 100 and 500 characters). Azure DevOps checks the rest when it validates.
ADO_TYPE_MAX_LEN = 100
ADO_PATH_MAX_LEN = 500
_ADO_TYPE = re.compile(r'^[^\x00-\x1f\x7f/\\$?#&%]{1,100}$')

#: The short label of an error class, for the section's chip.
CLASS_LABEL = {
    errors.TARGET_MISSING: lazy_gettext('Not found'),
    errors.REJECTED: lazy_gettext('Refused'),
    errors.TARGET_REFUSED: lazy_gettext('Refused'),
    errors.FORBIDDEN: lazy_gettext('Access denied'),
    errors.AUTH: lazy_gettext('Credential rejected'),
    errors.NOT_CONFIGURED: lazy_gettext('No credential'),
    errors.TRANSIENT: lazy_gettext('No answer'),
    errors.RATE_LIMITED: lazy_gettext('Rate limited'),
    errors.UNSUPPORTED: lazy_gettext('Not checked'),
    errors.UNKNOWN: lazy_gettext('Failed'),
}

_REFERENCE = re.compile(r'reference ([0-9a-f]{6,32})')


class BindingInputError(AdminInputError):
    """The form's own refusal (a missing connection, a malformed target): written for the person who sent it."""


class PolicyChoiceError(BindingInputError):
    """INTG-06 part A3: a workflow value Jira does not offer for its field. `validation` is the check that ran with the
    save, so the form can be drawn again with the lists it read."""

    def __init__(self, msgid, *, validation=None, **params):
        super().__init__(msgid, **params)
        self.validation = validation


class BindingRefused(Exception):
    """The tracker's definite answer refused the target (D4): nothing was saved. `validation` says why."""

    def __init__(self, validation):
        super().__init__(validation.message)
        self.validation = validation


@dataclass(frozen=True)
class TargetValidation:
    """What the tracker said about a target. `message` is the English sentence for the log, the audit row and the
    stored `last_validation_error` (SEC-10: fixed text and a reference, never the tracker's own words); a page shows
    `REASON_TEXT[reason]` instead. `facts` are (label, value) pairs for the result panel."""

    ok: bool
    reason: str
    error_class: str | None = None
    message: str = ''
    external_id: str | None = None
    name: str | None = None
    warnings: tuple = ()
    facts: tuple = ()
    status: int | None = None
    latency_ms: int | None = None
    checked_at: datetime | None = None
    reference: str | None = field(default=None, compare=False)
    #: What the form's provider fields offer (plan §3.2's second step; Jira: `issue_types`, `security_levels`,
    #: `priorities`, and what the save keeps: `issue_type_id`, `issue_type`, `priority_map`), or None.
    choices: dict | None = field(default=None, compare=False)

    @property
    def blocking(self):
        return not self.ok and self.error_class in BLOCKING


@dataclass(frozen=True)
class IssueTarget:
    """A target the issue form may offer: the Project's own binding (`source='binding'`, with its `binding` and
    `connection`), one a default or the repository address gives (`source='product'`, `'installation'`, `'automatic'`:
    `binding` is None for the automatic one, so every reader takes the model's defaults, confidential and the fixed
    labels) or one of the bridge's legacy targets (`source='legacy'`)."""

    tracker_type: str
    ref: str
    source: str
    connection: object = None
    binding: object = None

    @property
    def value(self):
        """The form's value for it (`<tracker type>::<target>`, INTG-02 part C's format)."""
        return f'{self.tracker_type}::{self.ref}'


def _now():
    return datetime.now(timezone.utc)


def _norm(ref):
    return str(ref or '').strip().strip('/').casefold()


# -- who may bind ------------------------------------------------------------------------------------------------------

def may_bind(user, project_id):
    """An administrator or `sec_admin`, or a person with owner access to the Project (K11)."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'role', None) in BINDING_ROLES:
        return True
    if not project_id:
        return False
    from services.access_service import get_project_access_level
    return get_project_access_level(user, project_id) == BINDING_LEVEL


def may_set_default(user):
    """Whether `user` writes a Product's or the installation's default issue target (`DEFAULT_ROLES`)."""
    return bool(user is not None and getattr(user, 'is_authenticated', False)
                and getattr(user, 'role', None) in DEFAULT_ROLES)


def project_owner_names(project_id):
    """The names of the people granted owner on the Project directly, for the read-only section's "who can change it"
    line (team and portfolio grants are not listed)."""
    from models import User, db
    from models.native import NativeProjectMember
    from utils.roles import READ_ONLY_ROLES
    rows = (db.session.query(User.name, User.email)
            .join(NativeProjectMember, NativeProjectMember.user_id == User.id)
            .filter(NativeProjectMember.product_id == project_id, NativeProjectMember.access_level == BINDING_LEVEL,
                    User.role.notin_(READ_ONLY_ROLES))   # KC-03: a manager's grant counts for nothing
            .order_by(User.name).all())
    return [name or email for name, email in rows]


# -- connections -------------------------------------------------------------------------------------------------------

def _tracker_provider(provider):
    """Whether `provider`'s issues can go through a saved connection: GitLab (part A), GitHub (part B)
    (`registry.CONNECTION_TRACKERS`), and its provider row is open."""
    from services.integrations import providers
    from services.issue_tracker.registry import CONNECTION_TRACKERS
    spec = providers.PROVIDERS.get(provider)
    return spec is not None and spec.enabled and provider in CONNECTION_TRACKERS


def takes_issues(connection):
    """Whether issues can be bound to `connection`: a saved row (D17: never the bridge's virtual one), enabled, with
    Issues on, of a provider whose issue tracker is open (GitLab since part A, GitHub since part B)."""
    if connection is None or getattr(connection, 'legacy', True):
        return False
    return bool(connection.enabled and connection.issues_enabled and _tracker_provider(connection.provider))


def connection_choices():
    """The saved connections for the section's select: (connection, selectable), by name. A connection that cannot
    take issues is listed but not selectable only when it is a disabled connection of an issue-taking provider (the
    mock's "disabled connection" row); the others are left out."""
    from services.integrations import connections
    choices = []
    for row in connections.saved_connections():
        if not _tracker_provider(row.provider) or not row.issues_enabled:
            continue
        choices.append((row, takes_issues(row)))
    return choices


def bitbucket_without_issues(project_id):
    """INTG-08 K31: whether a repository address of Project `project_id`'s environments sits on a Bitbucket connection.
    Bitbucket opens no issues (no issue adapter: `registry.capabilities_of` is empty), so the Project Settings section
    suggests a Jira connection for a Project like this when it has no binding. Any saved Bitbucket row counts, enabled
    or not: the repository is there either way."""
    from services.integrations import connections
    from services.issue_target_service import repository_addresses
    from services.issue_tracker import registry
    if not project_id:
        return False
    for address in repository_addresses(project_id):
        found = connections.for_uri(address)
        if found is None:
            continue
        provider = found[0].provider
        if provider == 'bitbucket' and not registry.capabilities_of(provider):
            return True
    return False


def single_jira_choice(choices):
    """The one active Jira connection among `connection_choices()`, or None when there are none or several (K31: the
    form preselects it only when the choice is not a guess)."""
    jira = [row for row, selectable in choices if selectable and row.provider == 'jira']
    return jira[0] if len(jira) == 1 else None


def _legacy_gitlab_host():
    from services.findings_service import _configured_gitlab_host
    from services.integrations.urls import normalise_host
    return normalise_host(_configured_gitlab_host())


def ref_label(provider):
    """What the target field is called for a provider."""
    return {
        'gitlab': lazy_gettext('Project path'),
        'github': lazy_gettext('Repository (owner/repo)'),
        'jira': lazy_gettext('Project key'),
        'azure_devops': lazy_gettext('Project'),
    }.get(provider, lazy_gettext('Target'))


# -- reading -----------------------------------------------------------------------------------------------------------

def binding_for(project_id):
    """The Project's own binding row (`scope_type = 'project'`; enabled or not), or None. A Product's or the
    installation's default that covers the Project is not this row: `issue_target_service.resolve_target` finds it."""
    if not project_id:
        return None
    from models import db
    from models.native import NativeIssueTrackerBinding
    return (db.session.query(NativeIssueTrackerBinding)
            .filter_by(scope_type=SCOPE_PROJECT, project_id=project_id).first())


def default_binding_for(scope, product_type_id=None):
    """The default row of `scope`: a Product's (`product_type_id`) or the installation's; None when not set (or for any
    other scope). Enabled or not."""
    from models import db
    from models.native import NativeIssueTrackerBinding as Binding
    if scope == SCOPE_PRODUCT:
        if not product_type_id:
            return None
        return db.session.query(Binding).filter_by(scope_type=SCOPE_PRODUCT, product_type_id=product_type_id).first()
    if scope == SCOPE_INSTALLATION:
        return db.session.query(Binding).filter_by(scope_type=SCOPE_INSTALLATION).first()
    return None


#: The `IssueTarget.source` of a row by its scope: the Project's own keeps `binding` (its tests' and readers' word).
_SOURCE_OF_SCOPE = {SCOPE_PROJECT: 'binding', SCOPE_PRODUCT: 'product', SCOPE_INSTALLATION: 'installation'}


def target_of(binding):
    """The target `binding` offers, or None: no binding, a disabled one (D-table: the form offers nothing), or one
    whose connection is not usable (disabled, Issues off). The row may be a Project's own or a default
    (`IssueTarget.source` says which)."""
    if binding is None or not binding.enabled or not takes_issues(binding.connection):
        return None
    source = _SOURCE_OF_SCOPE.get(getattr(binding, 'scope_type', None) or SCOPE_PROJECT, 'binding')
    return IssueTarget(binding.connection.provider, binding.target_ref, source, binding.connection, binding)


def target_for(project_id):
    """The bound target the issue form offers for a Project, or None (`target_of`)."""
    return target_of(binding_for(project_id))


def legacy_targets(project_id, tracker_types):
    """The bridge's targets (INTG-02 part C's interim rule) for a Project without a binding, per tracker type."""
    from services.issue_target_service import bound_targets
    found = []
    for tracker_type in tracker_types:
        for ref in bound_targets(project_id, tracker_type):
            found.append(IssueTarget(tracker_type, ref, 'legacy'))
    return found


def default_target(project_id, tracker_types=('gitlab',)):
    """The one target a bulk action uses: the resolved one (the Project's binding, or the automatic target while its
    switch is on: `issue_target_service.resolve_target`), else the bridge's first. None when there is neither, or the
    binding is disabled."""
    from services.issue_target_service import ROW_LAYERS, resolve_target
    resolved = resolve_target(project_id, preview=False)
    if resolved.layer in ROW_LAYERS or resolved.offered() is not None:
        return resolved.offered()
    legacy = legacy_targets(project_id, tracker_types)
    return legacy[0] if legacy else None


def binding_count(connection_id):
    """The rows that name a connection, of every scope (a Project's own binding, a Product's default, the
    installation's): the connection cannot be deleted while there are any (ON DELETE RESTRICT)."""
    from models import db
    from models.native import NativeIssueTrackerBinding
    return db.session.query(NativeIssueTrackerBinding.id).filter_by(connection_id=connection_id).count()


def linked_issue_count(project_id):
    """The Project's linked issues: they stay where they were opened when the binding changes (D19)."""
    from models import IssueLink, db
    from models.dashboard import LINK_LINKED
    from models.native import NativeEnvironment, NativeFinding, NativeIssueGroup, NativeTest
    findings_issues = (db.session.query(IssueLink.id)
                       .join(NativeFinding, IssueLink.finding_id == NativeFinding.id)
                       .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                       .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                       .filter(NativeEnvironment.product_id == project_id, IssueLink.link_state == LINK_LINKED).count())
    # INTG-12 part D: an SCA group's issue is a linked issue of the Project too.
    groups_issues = (db.session.query(IssueLink.id)
                     .join(NativeIssueGroup, NativeIssueGroup.id == IssueLink.group_id)
                     .filter(NativeIssueGroup.project_id == project_id, IssueLink.link_state == LINK_LINKED).count())
    return findings_issues + groups_issues


# -- input -------------------------------------------------------------------------------------------------------------

def clean_target_ref(provider, ref):
    """The target as it is stored: outer slashes and spaces off, then checked against the provider's form. A `..`
    segment, a space or a control character is refused."""
    ref = str(ref or '').strip().strip('/')
    if not ref:
        raise BindingInputError(N_('Enter the target.'))
    if len(ref) > TARGET_MAX_LEN:
        raise BindingInputError(N_('The target is longer than %(max)s characters.'), max=TARGET_MAX_LEN)
    pattern = TARGET_PATTERNS.get(provider)
    if '..' in ref.split('/') or '..' in ref or pattern is None or not pattern.match(ref):
        if provider == 'gitlab':
            raise BindingInputError(N_('A GitLab target is a project path: group/project, with subgroups if any.'))
        raise BindingInputError(N_('The target is not in the form this provider uses.'))
    return ref


def clean_labels(text):
    """The binding's extra labels as stored: comma separated, trimmed, each once (case aside), in the order typed;
    None for none. BindingInputError for a label longer than `LABEL_MAX_LEN`, more than `LABELS_MAX`, or a control
    character."""
    labels, seen = [], set()
    for part in str(text or '').split(','):
        label = ' '.join(part.split())
        if not label:
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in label):
            raise BindingInputError(N_('A label cannot contain control characters.'))
        if len(label) > LABEL_MAX_LEN:
            raise BindingInputError(N_('A label is longer than %(max)s characters.'), max=LABEL_MAX_LEN)
        if label.casefold() not in seen:
            seen.add(label.casefold())
            labels.append(label)
    if len(labels) > LABELS_MAX:
        raise BindingInputError(N_('Enter at most %(max)s extra labels.'), max=LABELS_MAX)
    joined = ', '.join(labels)
    if len(joined) > LABELS_COLUMN_MAX:
        raise BindingInputError(N_('The labels are longer than %(max)s characters together.'), max=LABELS_COLUMN_MAX)
    return joined or None


def extra_labels(binding):
    """The labels a binding adds to every issue (`clean_labels`'s list), [] for none."""
    if binding is None or not getattr(binding, 'labels', None):
        return []
    return [label.strip() for label in str(binding.labels).split(',') if label.strip()]


def saved_connection(connection_id):
    """The saved connection the form named, if it can take issues; BindingInputError otherwise."""
    from models import db
    from models.native import NativeIntegrationConnection
    try:
        connection = db.session.get(NativeIntegrationConnection, int(connection_id))
    except (TypeError, ValueError):
        connection = None
    if connection is None:
        raise BindingInputError(N_('Choose a connection.'))
    if not takes_issues(connection):
        raise BindingInputError(N_('This connection cannot take issues: it is disabled, or Issues are off for it.'))
    return connection


# -- validation --------------------------------------------------------------------------------------------------------

def _reference_of(text):
    match = _REFERENCE.search(str(text or ''))
    return match.group(1) if match else None


def _failed(error_class, reason, message, *, status=None, latency_ms=None, facts=(), choices=None):
    return TargetValidation(ok=False, reason=reason, error_class=error_class, message=message, status=status,
                            latency_ms=latency_ms, checked_at=_now(), reference=_reference_of(message),
                            facts=tuple(facts), choices=choices)


def validate_target(connection, target_ref, *, http=None, clock=None, fields=None):
    """Ask the tracker whether `target_ref` on `connection` takes issues: a `TargetValidation`. One request sequence,
    no pacing (interactive); nothing is written here. `fields` are the provider fields the form chose (Jira:
    `issue_type_id`, `security_level_id`, `priority_map`), checked with the target."""
    if connection.provider == 'gitlab':
        return _validate_gitlab(connection, target_ref, http=http, clock=clock or time.monotonic)
    if connection.provider == 'github':
        return _validate_github(connection, target_ref, http=http, clock=clock or time.monotonic)
    if connection.provider == 'jira':
        return _validate_jira(connection, target_ref, fields or {}, http=http, clock=clock or time.monotonic)
    if connection.provider == 'azure_devops':
        return _validate_azure_devops(connection, target_ref, fields or {}, http=http,
                                      clock=clock or time.monotonic)
    return _failed(errors.UNSUPPORTED, 'unsupported',
                   f'{connection.provider} targets cannot be validated yet.')


def _validate_gitlab(connection, target_ref, *, http, clock):
    """`GET /projects/:path` (plan §3.2): 404 is a missing target, Issues off a refusal; the project's id and name
    are kept. Below Reporter access is a warning: issues open, but may not close."""
    from services.integrations import connections
    from services.integrations.http import IntegrationRequestError
    own = http is None
    if own:
        if not connections.secret_of(connection):
            return _failed(errors.NOT_CONFIGURED, 'not_configured', 'The connection has no credential.')
        try:
            http = connections.http_for(connection)
        except ValueError as exc:
            return _failed(errors.NOT_CONFIGURED, 'not_configured', f'The connection cannot be used: {exc}.')
    started = clock()
    try:
        try:
            response = http.get(f'/projects/{urllib.parse.quote(target_ref, safe="")}')
        except IntegrationRequestError as exc:
            return _failed(exc.failure.error_class, 'transient', str(exc.failure),
                           latency_ms=int((clock() - started) * 1000))
        latency = int((clock() - started) * 1000)
        try:
            status = response.status_code
            if status == 404:
                return _failed(errors.TARGET_MISSING, 'target_missing',
                               f'GitLab could not find {target_ref}, or the connection cannot see it.',
                               status=404, latency_ms=latency)
            if status != 200:
                failure = http.failure(response, VALIDATE_LOG_TAG, target_ref)
                reason = failure.error_class if failure.error_class in REASON_TEXT else 'unknown'
                return _failed(failure.error_class, reason, str(failure), status=status, latency_ms=latency)
            try:
                body = response.json()
            except ValueError:
                body = None
        finally:
            response.close()
    finally:
        if own:
            http.close()
    if not isinstance(body, dict) or 'id' not in body:
        return _failed(errors.REJECTED, 'not_the_api', 'GitLab answered HTTP 200, but not with its API.',
                       status=200, latency_ms=latency)
    if body.get('issues_enabled') is False or body.get('issues_access_level') == 'disabled':
        return _failed(errors.REJECTED, 'issues_disabled', f'Issues are turned off in GitLab project {target_ref}.',
                       status=200, latency_ms=latency)
    warnings = []
    # INTG-14 part D: the role comes from the one shared reader (`scopes.gitlab_access_level`), the same one discovery's
    # role chip uses. No `permissions` object at all is not a verdict; a role below Reporter, or none, is a warning.
    access_level = gitlab_access_level(body.get('permissions'))
    if access_level is not None and access_level < GITLAB_REPORTER:
        warnings.append('low_access')
    name = str(body.get('name_with_namespace') or body.get('path_with_namespace') or target_ref)[:255]
    facts = [('name', name), ('id', str(body.get('id')))]
    if body.get('visibility'):
        facts.append(('visibility', str(body['visibility'])))
    return TargetValidation(ok=True, reason='ok', message='ok', external_id=str(body.get('id'))[:100], name=name,
                            warnings=tuple(warnings), facts=tuple(facts), status=200, latency_ms=latency,
                            checked_at=_now())


def _validate_github(connection, target_ref, *, http, clock):
    """`GET /repos/{owner}/{repo}` through the GitHub adapter (plan §3.2, INTG-05 part B): 404 is a missing target; a
    public repository (K10), one whose visibility the answer does not give, one with Issues off and an archived one
    are refused; no push access is a warning (labels and assignees are dropped silently). A GitHub App connection's
    read uses an installation token for that repository; when the App cannot get one, the save is refused."""
    from services.integrations import providers
    from services.issue_tracker.github import GitHubTrackerService
    tracker = GitHubTrackerService(connection=connection, http=http)
    if not tracker.is_configured():
        return _failed(errors.NOT_CONFIGURED, 'not_configured', 'The connection has no credential.')
    started = clock()
    status, body, failure = tracker.read_repository(target_ref)
    latency = int((clock() - started) * 1000)
    if failure is not None:
        if status == 404:
            return _failed(errors.TARGET_MISSING, 'target_missing',
                           f'GitHub could not find {target_ref}, or the connection cannot see it.',
                           status=404, latency_ms=latency)
        error_class = getattr(failure, 'error_class', None) or errors.UNKNOWN
        if (status is None and connection.auth_kind == providers.AUTH_GITHUB_APP
                and error_class in (errors.REJECTED, errors.NOT_FOUND, errors.FORBIDDEN)):
            # The App's token request was refused: not installed on the repository, or without Issues.
            return _failed(errors.REJECTED, 'app_token', str(failure), status=getattr(failure, 'status', None),
                           latency_ms=latency)
        reason = error_class if error_class in REASON_TEXT else 'unknown'
        return _failed(error_class, reason, str(failure), status=status, latency_ms=latency)
    if not isinstance(body, dict) or 'id' not in body:
        return _failed(errors.REJECTED, 'not_the_api', 'GitHub answered HTTP 200, but not with its API.',
                       status=status, latency_ms=latency)
    visibility = GitHubTrackerService.visibility_of(body)
    if visibility == 'public':
        return _failed(errors.TARGET_REFUSED, 'public_repository',
                       f'{target_ref} is a public GitHub repository; it cannot be bound (K10).',
                       status=200, latency_ms=latency)
    if visibility is None:
        return _failed(errors.REJECTED, 'visibility_unknown',
                       f"The visibility of {target_ref} could not be read from GitHub's answer.",
                       status=200, latency_ms=latency)
    if body.get('has_issues') is False:
        return _failed(errors.REJECTED, 'repository_issues_disabled',
                       f'Issues are turned off in GitHub repository {target_ref}.', status=200, latency_ms=latency)
    if body.get('archived') is True:
        return _failed(errors.REJECTED, 'archived', f'GitHub repository {target_ref} is archived.',
                       status=200, latency_ms=latency)
    warnings = []
    permissions = body.get('permissions') if isinstance(body.get('permissions'), dict) else None
    if permissions is not None and permissions.get('push') is False:
        warnings.append('no_push')
    name = str(body.get('full_name') or target_ref)[:255]
    facts = (('name', name), ('id', str(body.get('id'))), ('visibility', visibility))
    return TargetValidation(ok=True, reason='ok', message='ok', external_id=str(body.get('id'))[:100], name=name,
                            warnings=tuple(warnings), facts=facts, status=200, latency_ms=latency,
                            checked_at=_now())


# -- Jira (INTG-05 part C) ---------------------------------------------------------------------------------------------

def jira_fields(binding):
    """A binding's Jira fields, as `validate_target` takes them (with its workflow policy, INTG-06)."""
    if binding is None:
        return {}
    return {'issue_type_id': binding.issue_type_id, 'security_level_id': binding.security_level_id,
            'priority_map': binding.priority_map if isinstance(binding.priority_map, dict) else None,
            'workflow': jira_policy(binding)}


def _default_issue_type(types):
    """Plan §3.4: `Bug` when the project has it, else the first type that is not a sub-task."""
    creatable = [item for item in types if not item.get('subtask')]
    return (next((item for item in creatable if str(item.get('name') or '').casefold() == 'bug'), None)
            or (creatable[0] if creatable else None))


def _allowed(field_doc, key='name'):
    return [value for value in ((item or {}).get(key) for item in (field_doc or {}).get('allowedValues') or [])
            if value not in (None, '')]


def priority_map_for(wanted, allowed):
    """The binding's stored map (only what differs from the default, K15): `wanted` is {severity: name or None} as
    the form chose it (a severity it does not name keeps the default); with `allowed` (the project's priority names,
    or None when they could not be read) a name the project does not have becomes None, "no priority"."""
    from services.issue_tracker.jira import DEFAULT_PRIORITY_MAP
    stored = {}
    for severity, default in DEFAULT_PRIORITY_MAP.items():
        name = (wanted or {}).get(severity, default) if severity in (wanted or {}) else default
        if name is not None and allowed is not None and name not in allowed:
            name = None
        if name != default:
            stored[severity] = name
    return stored or None


def _statuses_fact(statuses, type_id):
    """'To Do: Open · In Progress: … · Done: Done' for the type `type_id`, and whether it has a Done status."""
    entry = next((item for item in statuses or [] if str(item.get('id')) == str(type_id)), None)
    if entry is None:
        return None, None
    groups = {'new': [], 'indeterminate': [], 'done': []}
    for status in entry.get('statuses') or []:
        key = str(((status or {}).get('statusCategory') or {}).get('key') or '')
        if key in groups and status.get('name'):
            groups[key].append(str(status['name']))
    labels = (('new', 'To Do'), ('indeterminate', 'In Progress'), ('done', 'Done'))
    text = ' · '.join(f"{label}: {', '.join(groups[key])}" for key, label in labels if groups[key])
    return text or None, bool(groups['done'])


def _validate_jira(connection, target_ref, fields, *, http, clock):
    """Plan §3.2, Jira: `GET /project/{key}` (404: a missing target), the creatable issue types (createmeta), the
    chosen type's create fields, and the project's statuses (C-3). Refused: a type that is not offered, no type at all,
    a type with a required field nobody fills, a security level that is not offered. Warnings: a severity whose
    priority the project lacks, Priority missing from the screen, security levels but none chosen, no Done status."""
    from services.issue_tracker.jira import FILLED_FIELDS, SEVERITIES, JiraTrackerService, required_unfilled
    tracker = JiraTrackerService(connection=connection, http=http)
    if not tracker.is_configured():
        return _failed(errors.NOT_CONFIGURED, 'not_configured', 'The connection has no credential.')
    started = clock()

    def latency():
        return int((clock() - started) * 1000)

    def refused(answer, what):
        failure = answer.failure
        status = answer.status
        if status == 404:
            return _failed(errors.TARGET_MISSING, 'target_missing',
                           f'Jira could not find project {target_ref}, or the connection cannot see it ({what}).',
                           status=404, latency_ms=latency())
        error_class = getattr(failure, 'error_class', None) or errors.UNKNOWN
        reason = error_class if error_class in REASON_TEXT else 'unknown'
        return _failed(error_class, reason, str(failure), status=status, latency_ms=latency())

    project = tracker.read_project(target_ref)
    if not project.ok:
        return refused(project, 'project')
    body = project.body if isinstance(project.body, dict) else None
    if body is None or 'id' not in body:
        return _failed(errors.REJECTED, 'not_the_api', 'Jira answered, but not with its API.',
                       status=project.status, latency_ms=latency())
    name = f"{target_ref} · {body.get('name') or target_ref}"[:255]
    facts = [('name', name), ('id', str(body.get('id')))]
    warnings = []
    # INTG-06 part D: a Data Center's version, read as the connection test reads it (no token first). It informs; an
    # unreadable answer leaves it out and decides nothing.
    server = tracker.data_center_version()
    if server is not None:
        shown, label, old = server
        facts.append(('jira_version', f'{shown} ({label})'))
        if old:
            warnings.append('jira_version_old')

    types, failed = tracker.create_meta_issue_types(target_ref)
    if failed is not None:
        return refused(failed, 'issue types')
    issue_types = [{'id': str(item.get('id')), 'name': str(item.get('name') or item.get('id')),
                    'subtask': bool(item.get('subtask'))} for item in types if item.get('id') is not None]
    choices = {'issue_types': issue_types, 'security_levels': [], 'priorities': None}
    wanted_id = str(fields.get('issue_type_id') or '').strip()
    if wanted_id:
        chosen = next((item for item in issue_types if item['id'] == wanted_id and not item['subtask']), None)
        if chosen is None:
            return _failed(errors.REJECTED, 'issue_type_missing',
                           f'Issue type {wanted_id} cannot be created in Jira project {target_ref}.',
                           status=200, latency_ms=latency(), facts=facts, choices=choices)
    else:
        chosen = _default_issue_type(issue_types)
        if chosen is None:
            return _failed(errors.REJECTED, 'no_issue_type',
                           f'No issue type can be created in Jira project {target_ref}.',
                           status=200, latency_ms=latency(), facts=facts, choices=choices)
    choices.update(issue_type_id=chosen['id'], issue_type=chosen['name'])
    facts.append(('issue_type', f"{chosen['name']} ({chosen['id']})"))

    type_fields, failed = tracker.create_meta_fields(target_ref, chosen['id'])
    if failed is not None:
        return refused(failed, 'issue type fields')
    by_id = {str(item.get('fieldId') or item.get('key') or ''): item for item in type_fields}

    levels = [{'id': str(item.get('id')), 'name': str(item.get('name') or item.get('id'))}
              for item in (by_id.get('security') or {}).get('allowedValues') or [] if item.get('id') is not None]
    choices['security_levels'] = levels
    level_id = str(fields.get('security_level_id') or '').strip()
    if level_id and level_id not in {level['id'] for level in levels}:
        return _failed(errors.REJECTED, 'security_level_missing',
                       f'Security level {level_id} is not offered for issue type {chosen["id"]} in {target_ref}.',
                       status=200, latency_ms=latency(), facts=facts, choices=choices)
    if levels:
        facts.append(('security_levels', ', '.join(level['name'] for level in levels)))
        if not level_id:
            warnings.append('no_security_level')

    priority_field = by_id.get('priority')
    allowed = _allowed(priority_field) if priority_field is not None else []
    choices['priorities'] = allowed
    wanted = fields.get('priority_map') if isinstance(fields.get('priority_map'), dict) else {}
    stored = priority_map_for(wanted, allowed)
    if priority_field is None:
        warnings.append('priority_not_on_screen')
    else:
        facts.append(('priorities', ', '.join(allowed) or '-'))
        from services.issue_tracker.jira import DEFAULT_PRIORITY_MAP
        # A severity whose name (the form's choice, else the default) the project does not have; one the form set
        # to "no priority" on purpose is not a warning.
        lacking = [severity for severity in SEVERITIES
                   if (wanted[severity] if severity in wanted else DEFAULT_PRIORITY_MAP[severity]) is not None
                   and (wanted[severity] if severity in wanted else DEFAULT_PRIORITY_MAP[severity]) not in allowed]
        if lacking:
            warnings.append('priority_missing')
            facts.append(('no_priority', ', '.join(lacking)))
    choices['priority_map'] = stored

    filled = set(FILLED_FIELDS)
    if level_id:
        filled.add('security')
    if priority_field is not None and all(priority_for_all(stored)):
        filled.add('priority')
    missing = required_unfilled(type_fields, filled=frozenset(filled))
    if missing:
        facts.append(('required', ', '.join(missing)))
        return _failed(errors.REJECTED, 'issue_type_fields',
                       f'Issue type {chosen["name"]} in {target_ref} requires a field this application cannot fill.',
                       status=200, latency_ms=latency(), facts=facts, choices=choices)

    statuses, _failed_statuses = tracker.project_statuses(target_ref)
    text, has_done = _statuses_fact(statuses, chosen['id'])
    if text:
        facts.append(('statuses', text))
        if not has_done:
            warnings.append('no_done_status')
    policy = fields.get('workflow')
    if policy is not None and getattr(policy, 'reference_issue', None):
        # INTG-06 part A (D9): a reference issue's dry run; its warnings never block the save.
        check = check_workflow(connection, target_ref, policy, http=http, issue_type_id=chosen['id'])
        if check.reason == 'reference_other_project':
            return _failed(errors.REJECTED, 'reference_other_project', check.message, status=200,
                           latency_ms=latency(), facts=facts, choices=choices)
        facts.extend(check.facts)
        warnings.extend(item for item in check.warnings if item not in warnings)
        choices['workflow'] = check.workflow
    return TargetValidation(ok=True, reason='ok', message='ok', external_id=str(body.get('id'))[:100], name=name,
                            warnings=tuple(warnings), facts=tuple(facts), status=200, latency_ms=latency(),
                            checked_at=_now(), choices=choices)


def same_jira_fields(binding, jira):
    """Whether the form's Jira fields are the saved binding's (an empty issue type is "the saved one")."""
    jira = jira or {}
    wanted_type = jira.get('issue_type_id')
    if wanted_type and wanted_type != binding.issue_type_id:
        return False
    if (jira.get('security_level_id') or None) != (binding.security_level_id or None):
        return False
    posted = jira.get('priority_map') or {}
    return not posted or priority_map_for(posted, None) == (binding.priority_map or None)


def priority_for_all(stored):
    """The priority each severity is sent with under `stored` (a binding's map): a list of names or None."""
    from services.issue_tracker.jira import SEVERITIES, priority_for
    return [priority_for(severity, stored) for severity in SEVERITIES]


def clean_jira_fields(form):
    """The Jira fields the section posted, as `validate_target` takes them: {'issue_type_id', 'security_level_id',
    'priority_map'} (a priority select's `NO_PRIORITY` is None). BindingInputError for a malformed value."""
    from services.issue_tracker.jira import SEVERITIES
    form = form or {}
    issue_type_id = str(form.get('issue_type_id') or '').strip()
    security_level_id = str(form.get('security_level_id') or '').strip()
    for value in (issue_type_id, security_level_id):
        if value and not _JIRA_ID.match(value):
            raise BindingInputError(N_('The issue type and the security level are chosen from the lists Jira gives.'))
    priorities = form.get('priorities') or {}
    wanted = {}
    for severity in SEVERITIES:
        if severity not in priorities:
            continue
        value = str(priorities[severity] or '').strip()
        if value == NO_PRIORITY:
            wanted[severity] = None
        elif value:
            if len(value) > PRIORITY_NAME_MAX_LEN or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
                raise BindingInputError(N_('A priority is chosen from the list Jira gives.'))
            wanted[severity] = value
    return {'issue_type_id': issue_type_id or None, 'security_level_id': security_level_id or None,
            'priority_map': wanted}


# -- Azure Boards (INTG-05 part D) -------------------------------------------------------------------------------------

def ado_fields(binding):
    """A binding's Azure Boards fields, as `validate_target` takes them."""
    if binding is None:
        return {}
    return {'issue_type': binding.issue_type, 'area_path': binding.area_path, 'iteration_path': binding.iteration_path}


def same_ado_fields(binding, ado):
    """Whether the form's Azure Boards fields are the saved binding's (an empty type is "the saved one")."""
    ado = ado or {}
    if ado.get('issue_type') and ado['issue_type'] != binding.issue_type:
        return False
    return ((ado.get('area_path') or None) == (binding.area_path or None)
            and (ado.get('iteration_path') or None) == (binding.iteration_path or None))


def clean_ado_fields(form):
    """The Azure Boards fields the section posted: {'issue_type', 'area_path', 'iteration_path'} (None when empty).
    BindingInputError for a malformed value; Azure DevOps checks the paths themselves (`validateOnly`)."""
    form = form or {}
    issue_type = ' '.join(str(form.get('work_item_type') or '').split())
    if issue_type and (len(issue_type) > ADO_TYPE_MAX_LEN or not _ADO_TYPE.match(issue_type)):
        raise BindingInputError(N_('The work item type is chosen from the list Azure DevOps gives.'))
    paths = {}
    for name in ('area_path', 'iteration_path'):
        value = str(form.get(name) or '').strip().strip('\\')
        if len(value) > ADO_PATH_MAX_LEN:
            raise BindingInputError(N_('A path is longer than %(max)s characters.'), max=ADO_PATH_MAX_LEN)
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value) or '/' in value:
            raise BindingInputError(N_('An area or iteration path is written with backslashes, as Project\\Team.'))
        paths[name] = value or None
    return {'issue_type': issue_type or None, **paths}


def _ado_default_type(types):
    """Plan §3.5: `Bug` when the project has it, else `Issue` (the Basic process' bugs)."""
    from services.issue_tracker.azure_devops import PREFERRED_TYPES
    by_name = {name.casefold(): name for name in types}
    return next((by_name[wanted.casefold()] for wanted in PREFERRED_TYPES if wanted.casefold() in by_name), None)


def _validate_azure_devops(connection, target_ref, fields, *, http, clock):
    """Plan §3.2, Azure Boards: `GET _apis/projects/{project}` (404: a missing target), the work item types, the
    chosen type's states, and a create Azure DevOps checks without saving (`validateOnly=true`) with the binding's
    area and iteration paths, tags and a priority. Refused: a type the project does not have (or neither Bug nor
    Issue to default to), an area or iteration path Azure DevOps refuses, any other refused field. Warnings: no area
    path (K10), a type without a Priority field (the check is repeated without it, and no priority is sent), a type
    without a Completed state."""
    from services.issue_tracker.azure_devops import (PRIORITY_FIELD, AzureDevOpsTrackerService, state_names_of)
    tracker = AzureDevOpsTrackerService(connection=connection, http=http)
    if not tracker.is_configured():
        return _failed(errors.NOT_CONFIGURED, 'not_configured', 'The connection has no credential.')
    started = clock()

    def latency():
        return int((clock() - started) * 1000)

    def refused(answer, what):
        if answer.status == 404:
            return _failed(errors.TARGET_MISSING, 'target_missing',
                           f'Azure DevOps could not find project {target_ref}, or the connection cannot see it '
                           f'({what}).', status=404, latency_ms=latency())
        error_class = getattr(answer.failure, 'error_class', None) or errors.UNKNOWN
        reason = error_class if error_class in REASON_TEXT else 'unknown'
        return _failed(error_class, reason, str(answer.failure), status=answer.status, latency_ms=latency())

    project = tracker.read_project(target_ref)
    if not project.ok:
        return refused(project, 'project')
    body = project.body if isinstance(project.body, dict) else None
    if body is None or not body.get('id'):
        return _failed(errors.REJECTED, 'not_the_api', 'Azure DevOps answered, but not with its API.',
                       status=project.status, latency_ms=latency())
    name = str(body.get('name') or target_ref)[:255]
    facts = [('name', name), ('id', str(body['id']))]

    types, failed = tracker.work_item_types(target_ref)
    if failed is not None:
        return refused(failed, 'work item types')
    choices = {'work_item_types': types}
    wanted = str(fields.get('issue_type') or '').strip()
    if wanted:
        chosen = next((item for item in types if item.casefold() == wanted.casefold()), None)
        if chosen is None:
            return _failed(errors.REJECTED, 'work_item_type_missing',
                           f'Azure DevOps project {target_ref} has no work item type {wanted}.',
                           status=200, latency_ms=latency(), facts=facts, choices=choices)
    else:
        chosen = _ado_default_type(types)
        if chosen is None:
            return _failed(errors.REJECTED, 'no_work_item_type',
                           f'Azure DevOps project {target_ref} has neither a Bug nor an Issue work item type.',
                           status=200, latency_ms=latency(), facts=facts, choices=choices)
    choices['issue_type'] = chosen
    facts.append(('work_item_type', chosen))

    states, failed = tracker.type_states(target_ref, chosen)
    if failed is not None:
        if failed.status == 404:
            return _failed(errors.REJECTED, 'work_item_type_missing',
                           f'Azure DevOps project {target_ref} has no work item type {chosen}.',
                           status=404, latency_ms=latency(), facts=facts, choices=choices)
        return refused(failed, 'states')
    names = state_names_of(states)
    warnings = []
    if not names['close']:
        warnings.append('no_completed_state')
    facts.append(('ado_states', f"Close: {names['close'] or '-'} · Reopen: {names['reopen'] or '-'}"))

    extra = {'area_path': fields.get('area_path'), 'iteration_path': fields.get('iteration_path'),
             'severity': 'High', 'send_priority': True}
    labels = ['Vulnerability', 'Security']
    answer = tracker.validate_create(target_ref, chosen, labels, extra)
    send_priority = True
    if not answer.ok and answer.status == 400 and PRIORITY_FIELD in (answer.text or ''):
        # The type has no Priority field (plan §3.5): checked again without it, and none is sent.
        send_priority = False
        extra['send_priority'] = False
        answer = tracker.validate_create(target_ref, chosen, labels, extra)
        if answer.ok:
            warnings.append('priority_not_in_type')
    if not answer.ok:
        if answer.status == 400:
            text = answer.text or ''
            if 'System.AreaPath' in text:
                reason, what = 'area_path_invalid', 'the area path'
            elif 'System.IterationPath' in text:
                reason, what = 'iteration_path_invalid', 'the iteration path'
            else:
                reason, what = 'work_item_refused', 'a field'
            facts.append(('refused_field', what))
            return _failed(errors.REJECTED, reason, f'Azure DevOps refused {what} of a {chosen} in {target_ref} '
                                                    f'(validateOnly; {answer.failure}).',
                           status=400, latency_ms=latency(), facts=facts, choices=choices)
        return refused(answer, 'validateOnly')
    if fields.get('area_path'):
        facts.append(('area_path', str(fields['area_path'])))
    else:
        warnings.append('no_area_path')
    if fields.get('iteration_path'):
        facts.append(('iteration_path', str(fields['iteration_path'])))
    choices['ado'] = {'type': chosen, 'close': names['close'], 'reopen': names['reopen'], 'closed': names['closed'],
                      'done': names['done'], 'priority': send_priority}
    return TargetValidation(ok=True, reason='ok', message='ok', external_id=str(body['id'])[:100], name=name,
                            warnings=tuple(warnings), facts=tuple(facts), status=200, latency_ms=latency(),
                            checked_at=_now(), choices=choices)


def _covering_rows(connection_id, project_id):
    """The rows of `connection_id` that govern Project `project_id`'s issues, in the order the resolution would take
    them: its own row, then its Product's default, then the installation's (ISSUE-AUTOBIND-01 part C). Another
    Project's row, and another Product's default, are never among them (SEC-082b L10). One statement."""
    from sqlalchemy import and_, case, or_, select
    from models import db
    from models.native import NativeIssueTrackerBinding as Binding, NativeProject
    product = select(NativeProject.prod_type_id).where(NativeProject.id == project_id).scalar_subquery()
    rank = case((Binding.scope_type == SCOPE_PROJECT, 0), (Binding.scope_type == SCOPE_PRODUCT, 1), else_=2)
    return (db.session.query(Binding)
            .filter(Binding.connection_id == connection_id,
                    or_(and_(Binding.scope_type == SCOPE_PROJECT, Binding.project_id == project_id),
                        and_(Binding.scope_type == SCOPE_PRODUCT, Binding.product_type_id == product),
                        Binding.scope_type == SCOPE_INSTALLATION))
            .order_by(rank, Binding.id).all())


def ado_state_names_for(connection_id, project_ref, project_id=None):
    """The state names validation stored for the binding of this connection and project
    (`state_names['azure_devops']`), or None: the one place an existing Azure Boards link reads a binding (the
    adapter uses them only for the type they were read for). `project_id` is the link's own Project (its finding's):
    only that Project's binding is read (SEC-082b L10; another Project's binding of the same Azure DevOps project is
    never used); without one there are none."""
    if connection_id is None or project_id is None:
        return None
    project = str(project_ref or '').strip().strip('/').split('/')[-1].casefold()
    for row in _covering_rows(connection_id, project_id):
        if str(row.target_ref or '').casefold() == project and isinstance(row.state_names, dict):
            found = row.state_names.get('azure_devops')
            if isinstance(found, dict):
                return found
    return None


def record_validation(binding, validation):
    """Write a validation's outcome on a binding: the time of a success (and the target's id and name), or the
    failure's class and sentence. A success clears an earlier failure."""
    if validation.ok:
        binding.last_validated_at = validation.checked_at or _now()
        binding.last_validation_error_class = None
        binding.last_validation_error = None
        if validation.external_id:
            binding.target_external_id = validation.external_id
        if validation.name:
            binding.target_name = validation.name
    else:
        binding.last_validation_error_class = (validation.error_class or errors.UNKNOWN)[:30]
        binding.last_validation_error = (validation.message or '')[:500]


# -- Jira workflow policy (INTG-06 part A) -----------------------------------------------------------------------------

def _policy_input_error(exc):
    """The form's refusal for a `PolicyError`: its sentence, with the parameters it names."""
    return BindingInputError(POLICY_ERROR_TEXT.get(exc.code, POLICY_ERROR_TEXT['shape']), **exc.params)


def refuse_unoffered_values(policy, validation, saved=None):
    """INTG-06 part A3: raise `PolicyChoiceError` for the first value of `policy`'s fields that is not among the values
    Jira listed for that field. The lists are those of the check that ran with the save (`validation.choices`; there is
    one only when the policy names a reference issue); a field the check did not list is not checked. A value the
    `saved` policy already holds for the field is kept until it is changed (Jira may have dropped it since), so saving
    something else does not fail on it."""
    from services.issue_tracker import jira_workflow as wf
    workflow = (validation.choices or {}).get('workflow') if validation is not None else None
    offered = {}
    for row in (workflow or {}).get('required_fields') or []:
        if not row.get('allowed'):
            continue
        entry = offered.setdefault(row['id'], {'name': row['name'], 'allowed': []})
        entry['allowed'].extend(item for item in row['allowed'] if item not in entry['allowed'])
    for field_id, item in policy.fields.items():
        entry = offered.get(field_id)
        if entry is None:
            continue
        held = (saved.fields.get(field_id) or {}).get('value') if saved is not None else None
        held = {str(value).strip().casefold() for value in (held if isinstance(held, list) else [held])
                if value is not None}
        values = item['value'] if isinstance(item['value'], list) else [item['value']]
        for value in values:
            if wf.match_choice(entry['allowed'], value) is not None or str(value).strip().casefold() in held:
                continue
            names = [choice['name'] for choice in entry['allowed']]
            shown = ', '.join(names[:OFFERED_SHOWN]) + (', …' if len(names) > OFFERED_SHOWN else '')
            raise PolicyChoiceError(FIELD_NOT_OFFERED, validation=validation, field=entry['name'], value=str(value),
                                    offered=shown)


def jira_policy(binding):
    """The binding's workflow policy (`state_names['jira']`), read leniently: the default when there is none."""
    from services.issue_tracker.jira_workflow import Policy
    state = getattr(binding, 'state_names', None)
    return Policy.from_json(state.get('jira') if isinstance(state, dict) else None)


def jira_policy_for(connection_id, project_ref, project_id=None):
    """The workflow policy for the issues of Jira project `project_ref` on connection `connection_id`, from the binding
    of the link's own Project (`project_id`: its finding's) when that binding is of this connection and key and holds
    one; else, in order, the default of the Project's Product and the installation's when they are of this connection
    and key and hold one (ISSUE-AUTOBIND-01 part C: a default's policy is the Jira project's workflow, and applies to the
    Projects it covers); else the default policy. Another Project's binding of the same connection and key is never
    read (SEC-082b L10: bindings are unique per Project, so several may name one Jira key, and one owner's close path and
    field values must not govern another's issues), nor another Product's default. The adapter reads it when an issue closes or reopens; a legacy link (no connection) and a
    caller that names no Project have the default."""
    from services.issue_tracker.jira_workflow import Policy
    key = str(project_ref or '').strip()
    if connection_id is None or project_id is None or not key:
        return Policy()
    for row in _covering_rows(connection_id, project_id):
        if str(row.target_ref or '').upper() != key.upper():
            continue
        # The first row of this connection and key governs, with or without a policy of its own: a Project's row that
        # keeps the default policy is not overridden by a Product's default.
        state = row.state_names
        if isinstance(state, dict) and isinstance(state.get('jira'), dict) and state['jira']:
            return Policy.from_json(state['jira'])
        return Policy()
    return Policy()


def save_jira_policy(project_id, data, *, actor=None):
    """Validate and store the Project's Jira workflow policy (`data`: the policy document, `jira_workflow.parse_policy`)
    under `state_names['jira']`, keeping the column's other keys. Only what differs from the default is stored; the
    default removes the key. Audited (`issue_binding_update`) in the same transaction. Returns (binding, policy);
    BindingInputError for a Project without a Jira binding or a policy that does not parse. Jira is not asked here:
    `check_workflow` is the dry run."""
    from models import db
    from services.issue_tracker.jira_workflow import PolicyError, parse_policy
    from utils.audit import log_action
    binding = binding_for(project_id)
    connection = binding.connection if binding is not None else None
    if connection is None or connection.provider != 'jira':
        raise BindingInputError(N_('Only a Jira target has a workflow policy.'))
    try:
        policy = parse_policy(data)
    except PolicyError as exc:
        raise _policy_input_error(exc) from None
    state = dict(binding.state_names) if isinstance(binding.state_names, dict) else {}
    stored = policy.to_json()
    if stored:
        state['jira'] = stored
    else:
        state.pop('jira', None)
    binding.state_names = state or None
    db.session.flush()
    log_action('issue_binding_update', target_type=AUDIT_TARGET, target_id=binding.id,
               detail=f'{_describe(binding, connection)}; workflow policy: {policy.describe()}',
               session=db.session, commit=False, actor=actor)
    db.session.commit()
    return binding, policy


#: The close reasons the Workflow block chooses a resolution for, in the order it lists them (`inactive` is the
#: reason of a close that has none of the others).
WORKFLOW_REASONS = ('mitigated', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted', 'inactive')

#: The kind a required screen field is stored under for each Jira schema type; a type not listed is one this
#: application cannot fill (the block shows it, disabled).
FIELD_KIND_OF_TYPE = {'string': 'string', 'number': 'number', 'user': 'user', 'array': 'array', 'option': 'option',
                      'priority': 'option', 'version': 'option', 'component': 'option', 'resolution': 'option'}


def workflow_document(raw):
    """The policy document (`jira_workflow.parse_policy`'s input) the Workflow block posted. `raw`: `close_mode`,
    `close_transition` (`"<id>|<name>"`, the select's value), the same for `reopen`, `resolutions` (reason -> name,
    empty: the default), `fields` (id -> {'kind', 'value': text, an array's comma separated; or, from a picker, a
    list of names}), `multi_step`,
    `reference_issue`. Nothing is checked here: the strict parser does."""
    raw = raw or {}
    doc = {}
    for goal in ('close', 'reopen'):
        mode = str(raw.get(f'{goal}_mode') or 'category').strip()
        if mode == 'transition':
            transition_id, _sep, name = str(raw.get(f'{goal}_transition') or '').partition('|')
            doc[goal] = {'mode': mode, 'transition_id': transition_id.strip(), 'transition_name': name.strip()[:255]}
        else:
            doc[goal] = {'mode': mode}
    doc['resolutions'] = {reason: str(name).strip() for reason, name in (raw.get('resolutions') or {}).items()
                          if str(name or '').strip()}
    fields = {}
    for field_id, item in (raw.get('fields') or {}).items():
        kind = (item or {}).get('kind')
        value = (item or {}).get('value')
        if isinstance(value, (list, tuple)):
            # INTG-06 part A3: a picker's values are separate names (one may hold a comma), never split again.
            parts = [str(part).strip() for part in value if str(part).strip()]
            if not parts:
                continue
            fields[field_id] = {'kind': kind, 'value': parts if kind == 'array' or len(parts) > 1 else parts[0]}
            continue
        text = str(value or '').strip()
        if not text:
            continue
        fields[field_id] = {'kind': kind,
                            'value': [part.strip() for part in text.split(',') if part.strip()]
                            if kind == 'array' else text}
    doc['fields'] = fields
    doc['multi_step'] = bool(raw.get('multi_step'))
    doc['reference_issue'] = str(raw.get('reference_issue') or '').strip()
    return doc


def policy_from_form(connection, raw):
    """The `Policy` the Workflow block posted, or None when there is nothing to change: not a Jira connection, or a
    form from a page without the block (`raw` None). BindingInputError for a policy that does not parse."""
    from services.issue_tracker.jira_workflow import PolicyError, parse_policy
    if raw is None or connection is None or connection.provider != 'jira':
        return None
    try:
        return parse_policy(workflow_document(raw))
    except PolicyError as exc:
        raise _policy_input_error(exc) from None


def same_policy(left, right):
    """Whether two policies choose the same thing (the time of the last check is not a choice)."""
    from dataclasses import replace
    return replace(left, checked_at=None) == replace(right, checked_at=None)


def stamped_policy(policy, saved, validation):
    """`policy` with the time of the check that ran with it: the validation's reference-issue check, else the saved
    policy's own time when nothing it chooses changed, else none (an older check no longer describes it)."""
    from dataclasses import replace
    workflow = (validation.choices or {}).get('workflow') if validation is not None else None
    if workflow and workflow.get('checked_at'):
        return replace(policy, checked_at=workflow['checked_at'])
    if saved is not None and same_policy(policy, saved):
        return replace(policy, checked_at=saved.checked_at)
    return replace(policy, checked_at=None)


@dataclass(frozen=True)
class WorkflowCheck:
    """A reference issue's dry run (D9): `facts` and `warnings` for the validation panel (`WARNING_TEXT` keys),
    `workflow` for the form (the issue's transitions, the resolution names, the required fields). `ok` is False only
    when Jira could not be asked (`error_class`, `message`), or when the reference issue is not of the target project
    (`reason='reference_other_project'`, `error_class` rejected: that one is a refusal, SEC-082b L11); what Jira answered
    is otherwise never a refusal here."""

    ok: bool
    facts: tuple = ()
    warnings: tuple = ()
    workflow: dict | None = None
    error_class: str | None = None
    message: str = ''
    reason: str = ''        # the `REASON_TEXT` key of a refusal (`reference_other_project`)


def _transition_label(plan, *, more=False):
    return f"{plan.transition_name} ({plan.transition_id}) → {plan.to_status}{' …' if more else ''}"


def _resolution_values(transitions, plan):
    """The resolution field's `allowedValues` of the planned transition, else of any transition that has one."""
    ordered = ([plan.transition] if plan is not None and plan.transition else []) + list(transitions)
    for transition in ordered:
        for field_id, document in ((transition or {}).get('fields') or {}).items():
            if isinstance(document, dict) and (field_id == 'resolution'
                                               or ((document.get('schema') or {}).get('system') == 'resolution')):
                return document.get('allowedValues') or []
    return None


def _other_project_check():
    return WorkflowCheck(False, warnings=('reference_other_project',), error_class=errors.REJECTED,
                         reason='reference_other_project',
                         message='The reference issue is not an issue of the target project.')


def check_workflow(connection, target_ref, policy, *, http=None, issue_type_id=None, reference_issue=None,
                   tracker=None):
    """D9: read the reference issue (`reference_issue`, else the policy's) and its transitions, and say what closing
    and reopening an issue like it would do under `policy` -- the transition, the fields filled and with what, what
    nothing fills, why no transition is offered. Nothing is posted. A `WorkflowCheck`."""
    from services.issue_tracker import jira_workflow as wf
    from services.issue_tracker.jira import JiraTrackerService
    policy = policy if isinstance(policy, wf.Policy) else wf.Policy.from_json(policy)
    key = str(reference_issue or policy.reference_issue or '').strip()
    if not key:
        return WorkflowCheck(True, warnings=('no_reference_issue',))
    wanted = str(target_ref or '').strip().upper()
    prefix = _JIRA_ISSUE_KEY.match(key.upper())
    if prefix and prefix.group(1) != wanted:
        # SEC-082b L11: an issue of another project is not read at all: the connection's account may see projects its
        # Project owners do not own, and the answer (status, transitions, required fields) would be theirs to read.
        return _other_project_check()
    tracker = tracker or JiraTrackerService(connection=connection, http=http, policy=policy)
    ok, read = tracker.read_workflow(key)
    if not ok:
        error_class = errors.error_class_of(read)
        refused_key = error_class == errors.REJECTED and getattr(read, 'status', None) is None
        if error_class == errors.NOT_FOUND or refused_key:
            # 404, or a key the adapter refused to send: there is no such issue to read.
            return WorkflowCheck(True, warnings=('reference_missing',))
        return WorkflowCheck(False, warnings=('workflow_not_read',), error_class=error_class, message=str(read))
    issue, transitions = read['issue'], read['transitions']
    available = [item for item in transitions if item.get('isAvailable', True) is not False]
    user_key = 'accountId' if tracker.cloud else 'name'
    facts, warnings = [('reference', f"{key} · {issue['status'] or '?'}")], []
    if issue['project'] and issue['project'].upper() != wanted:
        return _other_project_check()      # a moved issue keeps its old key: the project the answer names decides
    if issue_type_id and issue['issue_type'] and issue['issue_type'] != str(issue_type_id):
        warnings.append('reference_other_type')

    close_plan = None
    if wf.already_there(wf.CLOSE, issue['category']):
        warnings.append('close_not_read')
    else:
        close_plan = wf.plan_transition(available, wf.CLOSE, policy, 'mitigated', visited=[issue['status']],
                                        user_key=user_key)
        warnings.extend(f'{note}' for note in close_plan.notes)
        if close_plan.kind in ('direct', 'hop'):
            facts.append(('close', _transition_label(close_plan, more=close_plan.kind == 'hop')))
        elif close_plan.refusal == 'unfillable':
            facts.append(('close', _transition_label(close_plan)))
            facts.append(('close_missing', ', '.join(close_plan.missing)))
            warnings.append('close_fields_missing')
        else:
            diagnosis = wf.diagnose_refusal(wf.CLOSE, transitions) if tracker.cloud else None
            warnings.append({'hidden': 'close_hidden', 'no_permission': 'close_no_permission'}.get(
                diagnosis, 'close_no_transition'))
        if close_plan.filled:
            facts.append(('close_fields', ' · '.join(f'{name} ← {value}' for name, value in close_plan.filled)))

    allowed = _resolution_values(available, close_plan)
    resolutions = None
    if allowed is not None:
        resolutions = [str(item.get('name') or item.get('id')) for item in allowed if isinstance(item, dict)]
        chosen, lacking = [], []
        for reason in wf.CLOSE_REASONS:
            _body, name = wf.resolution_for(reason, policy, allowed)
            if name:
                chosen.append(f'{reason}: {name}')
            else:
                lacking.append(reason)
        facts.append(('resolutions', ' · '.join(chosen) or '-'))
        if lacking:
            facts.append(('no_resolution', ', '.join(lacking)))
            warnings.append('resolution_missing')

    if not wf.already_there(wf.REOPEN, issue['category']):
        reopen_plan = wf.plan_transition(available, wf.REOPEN, policy, user_key=user_key)
        warnings.extend(note for note in reopen_plan.notes if note not in warnings)
        if reopen_plan.kind == 'direct':
            facts.append(('reopen', _transition_label(reopen_plan)))
        elif reopen_plan.refusal == 'unfillable':
            facts.append(('reopen', _transition_label(reopen_plan)))
            facts.append(('reopen_missing', ', '.join(reopen_plan.missing)))
            warnings.append('reopen_fields_missing')
        else:
            warnings.append('reopen_no_transition')
    else:
        warnings.append('reopen_not_read')

    rows = []
    for transition in available:
        for field_id, document in wf.required_fields(transition):
            if field_id == 'resolution' or (document.get('schema') or {}).get('system') == 'resolution':
                continue
            row = {'id': field_id, 'name': str(document.get('name') or field_id),
                   'type': str((document.get('schema') or {}).get('type') or ''),
                   'transition_id': str(transition.get('id')),
                   'filled': wf.field_body(document, policy.fields.get(field_id), user_key=user_key) is not None}
            # INTG-06 part A3: what the screen offers for an option-like field, so the form draws a choice.
            choices = wf.field_choices(document, user_key=user_key)
            if choices is not None:
                row['allowed'] = choices
            rows.append(row)
    workflow = {
        'reference_issue': key, 'status': issue['status'], 'category': issue['category'],
        'transitions': [{'id': str(item.get('id')), 'name': str(item.get('name') or ''),
                         'to': wf.target_status(item), 'category': wf.category_of(item),
                         'available': item.get('isAvailable', True) is not False} for item in transitions],
        'resolutions': resolutions,
        'required_fields': rows,
        'checked_at': _now().strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    unique = []
    for item in warnings:
        if item not in unique:
            unique.append(item)
    return WorkflowCheck(True, tuple(facts), tuple(unique), workflow)


def check_form_workflow(connection, target_ref, policy, *, issue_type_id=None, http=None):
    """The section's "Check workflow": `check_workflow` for the form's (unsaved) `policy`, as a `TargetValidation` the
    result panel draws (`choices['workflow']` holds the lists the form chooses from). A Jira that could not be asked
    is a failed validation (its class and fixed sentence), never an exception; nothing is posted or saved."""
    check = check_workflow(connection, target_ref, policy, http=http, issue_type_id=issue_type_id)
    if not check.ok:
        reason = check.reason or (check.error_class if check.error_class in REASON_TEXT else 'unknown')
        return _failed(check.error_class or errors.UNKNOWN, reason, check.message or 'The workflow was not read.')
    return TargetValidation(ok=True, reason='ok', message='ok', warnings=tuple(check.warnings), facts=tuple(check.facts),
                            checked_at=_now(), choices={'workflow': check.workflow})


# -- writing -----------------------------------------------------------------------------------------------------------

def _subject(binding):
    """Whose row it is, for the audit detail: `scope: project, project #N`, `scope: product, product #N` or
    `scope: installation` (ISSUE-AUTOBIND-01 part C; a Project's row keeps its old `project #N` start)."""
    scope = getattr(binding, 'scope_type', None) or SCOPE_PROJECT
    if scope == SCOPE_PRODUCT:
        return f'scope: product, default of product #{binding.product_type_id}'
    if scope == SCOPE_INSTALLATION:
        return 'scope: installation, installation default'
    return f'project #{binding.project_id}'


def _describe(binding, connection):
    state = 'enabled' if binding.enabled else 'disabled'
    labels = f', labels: {binding.labels}' if getattr(binding, 'labels', None) else ''
    jira = ''
    if connection.provider == 'jira':
        jira = (f", issue type: {binding.issue_type_id or '-'}, security level: {binding.security_level_id or '-'}"
                f", priorities: {binding.priority_map or 'default'}")
    elif connection.provider == 'azure_devops':
        jira = (f", work item type: {binding.issue_type or '-'}, area path: {binding.area_path or '-'}"
                f", iteration path: {binding.iteration_path or '-'}")
    return (f'{_subject(binding)}: {connection.name} ({connection.host}) {binding.target_ref}, '
            f'{state}{labels}{jira}')


def _outcome(validation):
    if validation.ok:
        return 'validation ok' + (f" (warnings: {', '.join(validation.warnings)})" if validation.warnings else '')
    return f'validation {validation.error_class}' + (f' (HTTP {validation.status})' if validation.status else '')


def _validate(validator, connection, ref, jira, ado=None):
    """The validator's answer; the Jira fields go with a Jira target only and the Azure Boards fields with an Azure
    DevOps one (a test's validator may take two arguments)."""
    validator = validator or validate_target
    if connection.provider == 'jira':
        return validator(connection, ref, fields=jira or {})
    if connection.provider == 'azure_devops':
        return validator(connection, ref, fields=ado or {})
    return validator(connection, ref)


def _without_state(binding, key):
    """The binding's `state_names` without `key` (a provider's entry means nothing to another provider)."""
    if isinstance(binding.state_names, dict) and key in binding.state_names:
        state = {name: value for name, value in binding.state_names.items() if name != key}
        binding.state_names = state or None


def _store_ado_fields(binding, connection, validation, ado):
    """The binding's Azure Boards columns after a save (INTG-05 part D): the type validation chose and the state names
    it read, or -- when Azure DevOps could not be asked -- the form's type and no state names (the adapter then reads
    the type's states itself). Cleared for any other provider."""
    if connection.provider != 'azure_devops':
        binding.area_path = binding.iteration_path = None
        _without_state(binding, 'azure_devops')
        return
    ado = ado or {}
    choices = validation.choices or {}
    binding.issue_type_id = binding.security_level_id = None
    binding.priority_map = None
    _without_state(binding, 'jira')
    binding.area_path = ado.get('area_path') or None
    binding.iteration_path = ado.get('iteration_path') or None
    if validation.ok and choices.get('ado'):
        binding.issue_type = choices.get('issue_type')
        binding.state_names = dict(binding.state_names or {}, azure_devops=choices['ado'])
    else:
        binding.issue_type = ado.get('issue_type') or None
        _without_state(binding, 'azure_devops')


def _store_jira_fields(binding, connection, validation, jira):
    """The binding's Jira columns after a save: what validation chose (the default issue type when none was picked,
    the priorities the project has), or -- when Jira could not be asked -- what the form sent. Cleared for any other
    provider (Azure DevOps keeps its own type, `_store_ado_fields`)."""
    if connection.provider != 'jira':
        if connection.provider != 'azure_devops':
            binding.issue_type = None
        binding.issue_type_id = binding.security_level_id = None
        binding.priority_map = None
        # INTG-06: a Jira workflow policy means nothing to another provider.
        _without_state(binding, 'jira')
        return
    jira = jira or {}
    choices = validation.choices or {}
    if validation.ok:
        binding.issue_type_id = choices.get('issue_type_id')
        binding.issue_type = (choices.get('issue_type') or '')[:100] or None
        binding.priority_map = choices.get('priority_map')
    else:
        if binding.issue_type_id != jira.get('issue_type_id'):
            binding.issue_type = None
        binding.issue_type_id = jira.get('issue_type_id')
        binding.priority_map = priority_map_for(jira.get('priority_map'), None)
    binding.security_level_id = jira.get('security_level_id')


def _subject_row(scope, project_id, product_type_id):
    """The row of the subject a save, a delete or a validation names: the Project's own, a Product's default or the
    installation's. BindingInputError for an unknown scope, a missing subject or a subject that does not exist."""
    from models import db
    from models.native import NativeProduct, NativeProject
    if scope == SCOPE_PROJECT:
        if db.session.get(NativeProject, project_id) is None:
            raise BindingInputError(N_('Project not found.'))
        return binding_for(project_id)
    if scope == SCOPE_PRODUCT:
        if not product_type_id or db.session.get(NativeProduct, product_type_id) is None:
            raise BindingInputError(N_('Product not found.'))
        return default_binding_for(SCOPE_PRODUCT, product_type_id)
    if scope == SCOPE_INSTALLATION:
        return default_binding_for(SCOPE_INSTALLATION)
    raise BindingInputError(N_('Unknown scope.'))


def save_binding(project_id, connection_id, target_ref, *, enabled=True, actor=None, validator=None, detail=None,
                 labels=None, jira=None, ado=None, scope=SCOPE_PROJECT, product_type_id=None):
    """Create or change a binding row (D4): the target is validated first; a definite refusal raises `BindingRefused`
    and nothing is written; otherwise the row, the validation's outcome and the audit row commit together. Returns
    (binding, validation, created). `validator` is for tests (`validate_target`'s signature). `labels` (the form's text)
    are the extra labels, kept for a provider in `LABEL_PROVIDERS` only. `jira` is `clean_jira_fields`' answer: the issue
    type, the security level and the priorities, for a Jira target only; `ado` is `clean_ado_fields`' (the work item
    type, the area and iteration paths), for an Azure DevOps target only.

    `scope` (ISSUE-AUTOBIND-01 part C) is the one save path of every row: `project` (the Project's own, `project_id`),
    `product` (a Product's default, `product_type_id`) or `installation` (the installation's, no subject). The caller
    checks who may write it (`may_bind`, `may_set_default`); the audit detail names the scope and its subject."""
    from models import db
    from models.native import NativeIssueTrackerBinding
    from utils.audit import log_action
    existing = _subject_row(scope, project_id, product_type_id)
    connection = saved_connection(connection_id)
    ref = clean_target_ref(connection.provider, target_ref)
    extra = clean_labels(labels) if connection.provider in LABEL_PROVIDERS else None
    validation = _validate(validator, connection, ref, jira, ado)
    if validation.blocking:
        raise BindingRefused(validation)
    if connection.provider == 'jira' and (jira or {}).get('workflow') is not None:
        # INTG-06 part A3: a value Jira does not offer for its field, by the lists the check just read.
        refuse_unoffered_values(jira['workflow'], validation, jira_policy(existing) if existing is not None else None)

    binding = existing
    created = binding is None
    if created:
        binding = NativeIssueTrackerBinding(
            scope_type=scope, project_id=project_id if scope == SCOPE_PROJECT else None,
            product_type_id=product_type_id if scope == SCOPE_PRODUCT else None)
        db.session.add(binding)
    elif binding.connection_id != connection.id or _norm(binding.target_ref) != _norm(ref):
        # Another target: what validation wrote about the old one does not describe it.
        binding.target_external_id = binding.target_name = None
        binding.last_validated_at = None
    binding.connection_id = connection.id
    binding.connection = connection
    binding.target_ref = ref
    binding.labels = extra
    binding.enabled = bool(enabled)
    _store_jira_fields(binding, connection, validation, jira)
    _store_ado_fields(binding, connection, validation, ado)
    record_validation(binding, validation)
    try:
        with db.session.begin_nested():
            db.session.flush()
    except IntegrityError as exc:
        # Only the unique indexes (one row per Project, per Product, one installation row) mean "someone saved first".
        if getattr(exc.orig, 'pgcode', None) != '23505':
            raise
        raise BindingInputError(N_('Someone saved this target a moment ago. Reload the page and try again.')) from None
    log_action('issue_binding_create' if created else 'issue_binding_update', target_type=AUDIT_TARGET,
               target_id=binding.id,
               detail=f'{_describe(binding, connection)}; {_outcome(validation)}' + (f'; {detail}' if detail else ''),
               session=db.session, commit=False, actor=actor)
    db.session.commit()
    return binding, validation, created


def validate_saved(binding, *, actor=None, validator=None):
    """The section's Validate on the saved binding: ask the tracker, record the outcome, audit it. A Jira binding
    saved without an issue type (Jira could not be asked then) gets the one validation chose."""
    from models import db
    from utils.audit import log_action
    validation = _validate(validator, binding.connection, binding.target_ref, jira_fields(binding),
                           ado_fields(binding))
    record_validation(binding, validation)
    if validation.ok and binding.connection.provider == 'azure_devops' and (validation.choices or {}).get('ado'):
        # INTG-05 part D: the state names are read again with every validation.
        binding.issue_type = validation.choices.get('issue_type')
        binding.state_names = dict(binding.state_names or {}, azure_devops=validation.choices['ado'])
    if (validation.ok and binding.connection.provider == 'jira' and not binding.issue_type_id
            and (validation.choices or {}).get('issue_type_id')):
        binding.issue_type_id = validation.choices['issue_type_id']
        binding.issue_type = (validation.choices.get('issue_type') or '')[:100] or None
    log_action('issue_binding_validate', target_type=AUDIT_TARGET, target_id=binding.id,
               detail=f'{_describe(binding, binding.connection)}; {_outcome(validation)}',
               session=db.session, commit=False, actor=actor)
    db.session.commit()
    return validation


def delete_binding(project_id, *, actor=None, scope=SCOPE_PROJECT, product_type_id=None):
    """Remove a row (the Project's own by default; `scope='product'` or `'installation'` removes a default): False when
    there was none. Linked issues stay where they are (D19)."""
    from models import db
    from utils.audit import log_action
    # A Project that is gone has no row to remove (False), as before; a Product that is gone is an input error.
    binding = binding_for(project_id) if scope == SCOPE_PROJECT else _subject_row(scope, project_id, product_type_id)
    if binding is None:
        return False
    detail = _describe(binding, binding.connection)
    binding_id = binding.id
    db.session.delete(binding)
    log_action('issue_binding_delete', target_type=AUDIT_TARGET, target_id=binding_id, detail=detail,
               session=db.session, commit=False, actor=actor)
    db.session.commit()
    return True


# -- the project mappings (D2, D20) ------------------------------------------------------------------------------------

@dataclass(frozen=True)
class MappingCandidate:
    """What converting one `project_mapping` row would bind: `reason` is None when it can be converted, else why not
    (`no_project`, `already_bound`, `no_connection`, `not_gitlab`, `bad_target`)."""

    mapping: object
    project: object = None
    connection: object = None
    ref: str | None = None
    reason: str | None = None


CANDIDATE_TEXT = {
    'no_project': lazy_gettext('No project has this name any more.'),
    'already_bound': lazy_gettext('The project already has a binding.'),
    'no_connection': lazy_gettext('No connection in Integrations › Connections takes issues for this GitLab address: '
                                  'add one first.'),
    'not_gitlab': lazy_gettext('Only GitLab mappings can be converted in this release.'),
    'bad_target': lazy_gettext('The mapped path is not a GitLab project path.'),
}


def mapping_candidate(mapping):
    """Whether `mapping` can become a binding: its Project by name, a saved GitLab connection that takes issues on the
    legacy GitLab host (the host the mapping's path has always been opened on), and a well-formed path."""
    from models import db
    from models.native import NativeProject
    from services.integrations import connections
    project = db.session.query(NativeProject).filter_by(name=mapping.product_name).first()
    if project is None:
        return MappingCandidate(mapping, reason='no_project')
    if (mapping.tracker_type or 'gitlab') != 'gitlab':
        return MappingCandidate(mapping, project, reason='not_gitlab')
    if binding_for(project.id) is not None:
        return MappingCandidate(mapping, project, reason='already_bound')
    host = _legacy_gitlab_host()
    connection = connections.by_host(host) if host else None
    if not takes_issues(connection) or connection.provider != 'gitlab':
        return MappingCandidate(mapping, project, reason='no_connection')
    try:
        ref = clean_target_ref('gitlab', mapping.project_ref or mapping.gitlab_path)
    except BindingInputError:
        return MappingCandidate(mapping, project, connection, reason='bad_target')
    return MappingCandidate(mapping, project, connection, ref)


def unconverted_gitlab_mappings():
    """The `project_mapping` rows that still need the legacy GitLab address: GitLab mappings of a Project that exists,
    has no binding and whose path is a well-formed GitLab path (the rows `convert_mapping` could bind once a connection
    takes the legacy host). Independent of the connections themselves, so it answers the same before and after
    `GITLAB_URL` is cleared. The Legacy settings card refuses to clear `GITLAB_URL` while one exists."""
    from models import ProjectMapping, db
    from models.native import NativeProject
    found = []
    for mapping in db.session.query(ProjectMapping).order_by(ProjectMapping.id).all():
        if (mapping.tracker_type or 'gitlab') != 'gitlab':
            continue
        project = db.session.query(NativeProject).filter_by(name=mapping.product_name).first()
        if project is None or binding_for(project.id) is not None:
            continue
        try:
            clean_target_ref('gitlab', mapping.project_ref or mapping.gitlab_path)
        except BindingInputError:
            continue
        found.append(mapping)
    return found


def mapping_for_project(project):
    """The `project_mapping` row of a Project (by name), or None."""
    from models import ProjectMapping, db
    return db.session.query(ProjectMapping).filter_by(product_name=project.name).first()


def convert_mapping(mapping, *, actor=None, validator=None):
    """Bind the mapping's Project to its mapped path on the legacy GitLab host's connection, validated first (D4).
    The mapping row stays as it is (D20). Returns `save_binding`'s triple; BindingInputError when it cannot be
    converted, BindingRefused when the tracker refuses the target."""
    candidate = mapping_candidate(mapping)
    if candidate.reason is not None:
        raise BindingInputError(N_('This mapping cannot be converted: %(reason)s'),
                                reason=str(CANDIDATE_TEXT[candidate.reason]))
    return save_binding(candidate.project.id, candidate.connection.id, candidate.ref, actor=actor,
                        validator=validator, detail=f'converted from project_mapping #{mapping.id}')


def convert_all_mappings(*, actor=None, validator=None, limit=CONVERT_ALL_BATCH):
    """Convert every mapping that can be (one candidate each), at most `limit` per call. A summary dict: converted,
    refused (the tracker's definite answer), skipped (not convertible), left (convertible, beyond `limit`)."""
    from models import ProjectMapping, db
    summary = {'converted': 0, 'warned': 0, 'refused': 0, 'skipped': 0, 'left': 0}
    for mapping in db.session.query(ProjectMapping).order_by(ProjectMapping.id).all():
        candidate = mapping_candidate(mapping)
        if candidate.reason is not None:
            summary['skipped'] += 1
            continue
        if summary['converted'] + summary['refused'] >= limit:
            summary['left'] += 1
            continue
        try:
            _binding, validation, _created = save_binding(
                candidate.project.id, candidate.connection.id, candidate.ref, actor=actor, validator=validator,
                detail=f'converted from project_mapping #{mapping.id}')
        except BindingRefused:
            summary['refused'] += 1
            continue
        summary['converted'] += 1
        if not validation.ok:
            summary['warned'] += 1
    return summary
