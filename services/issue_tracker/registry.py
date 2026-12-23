"""services/issue_tracker/registry.py -- which adapter, over which connection, serves an issue (INTG-02; INTG-03 C2).

`get_tracker(tracker_type)` keeps INTG-02's signature: it builds the adapter of the one connection that serves a call
without a connection of its own (`connections.select`: the connection on the legacy `GITLAB_URL` host -- the saved
one that took it, else the virtual one -- or the only GitLab connection there is). A link written since migration 203
names its saved connection (`issue_link.connection_id`); `get_tracker(tracker_type, connection_id=...)` builds that
one. `get_tracker_for(connection)` builds the adapter of a given connection.

When no connection can serve, a GitLab adapter is still returned, one that answers every call with a
`not_configured` failure and calls nobody: the delivery queue, the sweep and the forms already treat that class
("GitLab is not configured", "the connection is disabled", or several GitLab connections and none the legacy
settings name). Since INTG-05 part B GitHub is served the same way: a link or a binding that names a saved GitHub
connection gets that connection's adapter (or one that refuses every call when it is disabled or has Issues off), and
a link without one keeps the legacy `GITHUB_API_TOKEN` connection it was opened with. Since INTG-05 part C Jira is
served the same way (a saved Jira Cloud connection, or the legacy `JIRA_URL` one for a link without one), and since
part D Azure Boards (a saved Azure DevOps connection, Services or Server, or the legacy `AZURE_DEVOPS_TOKEN` for a link
without one).

`SUPPORTED_TRACKERS` are the provider table's rows that name an issue adapter (`providers.PROVIDERS[...].tracker_class`,
INTG-05 part E); `tracker_class` imports the class that row names. `CONNECTION_TRACKERS` are the providers whose issues
a saved connection can take (and a binding can name). What an adapter can do is its `capabilities`
(`capabilities_of(tracker_type)` asks the class, without building it).

`connection_key(tracker_type, connection_id)` is the key pacing, a run's stopped trackers and the read-back cache
use: the tracker type for a link without a saved connection (INTG-02's key, unchanged), `<type>#<id>` for one with.
"""
import importlib
import logging

from services.integrations.providers import PROVIDERS
from utils.helpers import ascii_int

logger = logging.getLogger(__name__)

#: The trackers an issue link can name, in the provider table's order (INTG-05 part E: from the table, not a second
#: list): GitLab, GitHub, Jira, Azure DevOps. Bitbucket has no issue adapter (INTG-08 D2: its issues go to Jira).
SUPPORTED_TRACKERS = [name for name, spec in PROVIDERS.items() if spec.tracker_class]

#: The providers whose issue adapter is built from a saved connection, so a connection with Issues on can be bound to
#: a Project (`issue_binding_service.takes_issues`): GitLab since INTG-03 C2, GitHub since INTG-05 part B, Jira since
#: part C, Azure DevOps since part D.
CONNECTION_TRACKERS = ('gitlab', 'github', 'jira', 'azure_devops')


def tracker_class(tracker_type: str):
    """The adapter class for `tracker_type`, without building it: no token is read, no settings are touched. The
    class is the one the provider table's row names (`tracker_class`, a dotted path).

    For a capability question asked before any call is made (`capabilities_of`, `SUPPORTS_DUE_DATE` before a
    due-date obligation is staged; INTG-02 part B). `get_tracker` builds the adapter itself.
    """
    spec = PROVIDERS.get(tracker_type) if isinstance(tracker_type, str) else None
    if spec is None or not spec.tracker_class:
        raise ValueError(f"Unknown tracker type: {tracker_type!r}. Supported: {SUPPORTED_TRACKERS}")
    module, _, name = spec.tracker_class.rpartition('.')
    return getattr(importlib.import_module(module), name)


def capabilities_of(tracker_type):
    """What `tracker_type`'s adapter can do (plan §3.6), asked of the class: no token, no setting is read. None is
    GitLab (a link from before INTG-02 names no type); an unknown type can do nothing."""
    try:
        return frozenset(tracker_class(tracker_type or 'gitlab').capabilities)
    except Exception:
        return frozenset()


def connection_key(tracker_type, connection_id=None):
    """The key of a link's connection: `tracker_type` for the legacy one (no saved connection), `<type>#<id>`."""
    tracker_type = tracker_type or 'gitlab'
    return tracker_type if connection_id is None else f'{tracker_type}#{int(connection_id)}'


def adapter_connection_key(tracker_type, connection, connection_id):
    """The pacing key of an adapter's connection: `connection_key` for a saved or legacy one, and for an add form's
    unsaved test (no id, `unsaved_key` set by `transient_connection`, INTG-TBS-F1) that key itself, as the model's
    `key` does, so it never shares state with the legacy `<tracker_type>` key."""
    if connection_id is None and not getattr(connection, 'legacy', False) \
            and getattr(connection, 'id', None) is None:
        unsaved = getattr(connection, 'unsaved_key', None)
        if isinstance(unsaved, str) and unsaved:
            return unsaved
    return connection_key(tracker_type, connection_id)


def link_connection_id(link):
    """The saved connection a link names (`issue_link.connection_id`), or None: never a stand-in's attribute."""
    value = getattr(link, 'connection_id', None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def parse_connection_key(key):
    """(tracker type, connection id or None) of a `connection_key`."""
    tracker_type, _, connection_id = str(key or 'gitlab').partition('#')
    return (tracker_type or 'gitlab'), ascii_int(connection_id)


def build_tracker(get_tracker, tracker_type, connection_id=None):
    """`get_tracker(tracker_type)` -- or with `connection_id=` when the link names a saved connection. A caller's own
    `get_tracker` (a test's, a job's) that takes the type alone keeps working for every link without one."""
    if connection_id is None:
        return get_tracker(tracker_type)
    return get_tracker(tracker_type, connection_id=connection_id)


_SELECT_SENTENCES = {
    'not_configured': "GitLab is not configured: set its address in Integrations › Connections.",
    'disabled': "The GitLab connection for this issue is disabled (Integrations › Connections).",
    'ambiguous': "More than one GitLab connection could serve this issue and none is chosen for it; the issue is "
                 "not written to either (Integrations › Connections).",
}


def _unavailable(sentence):
    from services.issue_tracker.errors import not_configured
    from services.issue_tracker.gitlab import GitLabTrackerService
    return GitLabTrackerService(unavailable=not_configured(sentence))


def _gitlab_connection(connection_id):
    """(connection, None) or (None, sentence) for a GitLab issue call."""
    from services.integrations import connections
    if connection_id is not None:
        from models import db
        from models.native import NativeIntegrationConnection
        row = db.session.get(NativeIntegrationConnection, int(connection_id))
        if row is not None:
            if row.provider != 'gitlab':
                return None, f"The connection {row.name!r} is not a GitLab connection."
            if not connections.usable(row, 'issues'):
                return None, f"The GitLab connection {row.name!r} is disabled or does not handle issues."
            return row, None
        # Deleted meanwhile (the foreign key cleared it on the link): the link's issue was made on the GitLab the
        # legacy rule finds, as for every link from before the column.
    connection, reason = connections.select('gitlab', 'issues')
    if connection is None:
        return None, _SELECT_SENTENCES.get(reason, _SELECT_SENTENCES['not_configured'])
    return connection, None


_PROVIDER_LABELS = {'github': 'GitHub', 'jira': 'Jira', 'azure_devops': 'Azure DevOps'}


def _saved_tracker(provider, connection_id):
    """INTG-05 parts B-D: the adapter of the saved connection `connection_id` names (GitHub, Jira, Azure DevOps), one
    that refuses every call when that connection is not of `provider`, is disabled or has Issues off, or -- without a
    saved connection (every link from before the part), or when it was deleted meanwhile -- the legacy settings' one
    (`GITHUB_API_TOKEN`, `JIRA_URL`, `AZURE_DEVOPS_TOKEN`)."""
    from services.issue_tracker.errors import not_configured
    from services.settings_service import SettingsService
    adapter = tracker_class(provider)
    label = _PROVIDER_LABELS.get(provider, provider)
    if connection_id is not None:
        from models import db
        from models.native import NativeIntegrationConnection
        from services.integrations import connections
        row = db.session.get(NativeIntegrationConnection, int(connection_id))
        if row is not None:
            if row.provider != provider:
                return adapter(unavailable=not_configured(f"The connection {row.name!r} is not a {label} connection."))
            if not connections.usable(row, 'issues'):
                return adapter(unavailable=not_configured(
                    f"The {label} connection {row.name!r} is disabled or does not handle issues "
                    f"(Integrations › Connections)."))
            return adapter(connection=row)
    return adapter(settings_service=SettingsService())


def get_tracker(tracker_type: str, connection_id=None):
    """Factory: the adapter for `tracker_type`, over the connection `connection_id` names (a saved one) or, without
    one, the connection `connections.select` picks (GitHub, Jira and Azure DevOps: the legacy settings' one). A GitLab
    without a usable connection is an adapter that refuses every call with `not_configured`; so is a GitHub, Jira or
    Azure DevOps whose named connection is disabled or has Issues off."""
    if tracker_type == 'gitlab':
        connection, sentence = _gitlab_connection(connection_id)
        if connection is None:
            return _unavailable(sentence)
        return get_tracker_for(connection)
    if tracker_type in ('github', 'jira', 'azure_devops'):
        return _saved_tracker(tracker_type, connection_id)
    from services.settings_service import SettingsService
    return tracker_class(tracker_type)(settings_service=SettingsService())


def get_tracker_for(connection):
    """The adapter of `connection` (saved or virtual). GitLab, GitHub, Jira and saved Azure DevOps connections' adapters
    take the connection itself; the virtual `AZURE_DEVOPS_TOKEN` connection's adapter reads its legacy setting (its
    links name the organization in their `org/project` ref)."""
    if connection.provider == 'gitlab':
        from services.issue_tracker.gitlab import GitLabTrackerService
        return GitLabTrackerService(connection=connection)
    if connection.provider in ('github', 'jira'):
        return tracker_class(connection.provider)(connection=connection)
    if connection.provider == 'azure_devops' and not getattr(connection, 'legacy', False):
        return tracker_class('azure_devops')(connection=connection)
    from services.settings_service import SettingsService
    return tracker_class(connection.provider)(settings_service=SettingsService())


def connection_id_for_target(tracker_type, project_id, project_ref):
    """The saved connection a new issue in `project_ref` goes through, when the target is the repository of one of
    the Project's environments on a saved connection's host (two GitLab instances: each target on its own); None
    otherwise, which is the legacy rule (`get_tracker(tracker_type)`).

    For a Project without a tracker binding only (the bridge's targets): a bound Project's issues go through the
    binding's connection, which wins over this (`issue_target_service.creation_decision`, INTG-05 part A)."""
    if tracker_type != 'gitlab' or not project_id or not project_ref:
        return None
    from services.integrations.connections import saved_connections
    if not any(row.provider == tracker_type for row in saved_connections()):
        return None         # only the legacy connection: nothing to tell apart
    from services.issue_target_service import connection_for_target
    connection = connection_for_target(project_id, tracker_type, project_ref)
    if connection is None or connection.legacy:
        return None
    return connection.id

