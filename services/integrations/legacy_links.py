"""services/integrations/legacy_links.py -- adopt the older GitLab issue links into the saved connection that serves them
(INTG-SCM-TAB-RETIRE-01 part C, owner decision Q2 of 2026-10-24: not a button, a one-time administrator task).

An issue link written before migration 203 has `connection_id` NULL: the legacy rule. Every read of it asks
`connections.select`, which for GitLab looks the host up from the `GITLAB_URL` setting and takes the saved connection
that has the host. So the link already goes through the saved connection; only the lookup needs `GITLAB_URL`. Setting
`connection_id` on the link says the same thing in the row, and lets the setting be cleared (the Legacy settings
card's Clear, once no older issue is left).

The function is the owner's: a one-off, owner-run script runs it as `dry-run` and `apply`; there is no route.

What a link needs to be adopted (everything else stays as it is, and the dry run says how many and why):
- `tracker_type = 'gitlab'` and `connection_id IS NULL`;
- `link_state` `linked` or `orphaned` (a `creating` row is a claim whose issue is not opened yet: it completes with
  the adapter that opened it, so it is left alone);
- the host of its issue address (`issue_url`, else `gitlab_issue_url`) is the host of a saved connection of provider
  `gitlab`, enabled and with Issues on. The link's issue stays on the instance it was opened on, so a link whose
  address names a host no saved connection has stays legacy (the virtual connection of `GITLAB_URL` serves it).
Closed links are adopted like open ones: a closed link's tracker is read again (the finding becomes active, the drift
sweep stages the reopen, the tracker poll reads links closed in the last `CLOSED_POLL_DAYS`).

What other trackers would need, if it were ever wanted (not built here; the plan's section 2.3 is the design):
- GitHub, Jira and Azure DevOps links keep the *legacy credential* (`legacy_github_connection`, `legacy_jira_connection`,
  the Boards adapter with `AZURE_DEVOPS_TOKEN`) even when a saved connection took the host, so adopting them changes
  the credential the next read sends. That needs the per-repository check that the saved connection's credential
  reaches the repository or project, a host rule per provider (GitHub: `providers.HOST_ALIASES`; Jira: the connection's
  host; Azure DevOps: `_ado_organization_of_address(issue_url)` or the first segment of `tracker_project_ref` equals the
  connection's organization), and for Jira the binding's workflow policy that a moved link starts taking on close, and
  for Azure DevOps a cold work-item cache (it is per `connection_id`).
"""
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sqlalchemy import update

from services.integrations import connections
from services.integrations.urls import normalise_host

ADOPT_ACTION = 'issue_links_adopted'

#: Why a link is not adopted (the dry run prints these).
SKIP_CREATING = 'creating'                # a claim whose issue is not opened yet
SKIP_NO_ADDRESS = 'no_address'            # no issue address to read a host from
SKIP_NO_CONNECTION = 'no_connection'      # no saved GitLab connection has the address's host
SKIP_NOT_USABLE = 'not_usable'            # the saved connection is disabled or has Issues off

SKIP_TEXT = {
    SKIP_CREATING: 'still being created',
    SKIP_NO_ADDRESS: 'no issue address',
    SKIP_NO_CONNECTION: 'no saved GitLab connection has its host',
    SKIP_NOT_USABLE: 'its connection is disabled or has Issues off',
}

NO_REPOSITORY = '(no repository)'


class CountMismatch(Exception):
    """The links the rule adopts are not the number the owner read in the dry run."""

    def __init__(self, found, expected):
        super().__init__(f'the rule adopts {found} link(s), the expected count is {expected}')
        self.found = found
        self.expected = expected


@dataclass
class AdoptionPlan:
    """What the move would do now. `moves` maps a saved connection's id to the ids of the links it adopts; `by_repository`
    maps the connection id to `{tracker_project_ref: links}`; `skipped` counts the links left alone by reason."""
    connections: dict = field(default_factory=dict)      # connection id -> the saved row
    moves: dict = field(default_factory=dict)            # connection id -> [link id]
    by_repository: dict = field(default_factory=dict)    # connection id -> Counter(ref)
    by_status: Counter = field(default_factory=Counter)  # 'opened' / 'closed' -> links adopted
    skipped: Counter = field(default_factory=Counter)    # reason -> links

    @property
    def count(self):
        return sum(len(ids) for ids in self.moves.values())

    @property
    def link_ids(self):
        return sorted(link_id for ids in self.moves.values() for link_id in ids)

    @property
    def skipped_count(self):
        return sum(self.skipped.values())


def _host_of(link):
    """The host of the link's issue address, normalised as connections compare it, or ''."""
    for address in (link.issue_url, link.gitlab_issue_url):
        if not isinstance(address, str) or not address.strip():
            continue
        try:
            host = normalise_host(urlsplit(address.strip()).hostname)
        except ValueError:
            continue
        if host:
            return host
    return ''


def plan_gitlab_adoption(session):
    """The links the move adopts now and the ones it leaves, from the rows as they are. Reads only."""
    from models import IssueLink
    from models.dashboard import LINK_CREATING

    plan = AdoptionPlan()
    saved_for_host = {}
    rows = (session.query(IssueLink)
            .filter(IssueLink.tracker_type == 'gitlab', IssueLink.connection_id.is_(None))
            .order_by(IssueLink.id).all())
    for link in rows:
        if link.link_state == LINK_CREATING:
            plan.skipped[SKIP_CREATING] += 1
            continue
        host = _host_of(link)
        if not host:
            plan.skipped[SKIP_NO_ADDRESS] += 1
            continue
        if host not in saved_for_host:
            saved_for_host[host] = connections.saved_by_host(host)
        connection = saved_for_host[host]
        if connection is None or connection.provider != 'gitlab':
            plan.skipped[SKIP_NO_CONNECTION] += 1
            continue
        if not connections.usable(connection, 'issues'):
            plan.skipped[SKIP_NOT_USABLE] += 1
            continue
        plan.connections[connection.id] = connection
        plan.moves.setdefault(connection.id, []).append(link.id)
        plan.by_repository.setdefault(connection.id, Counter())[link.tracker_project_ref or NO_REPOSITORY] += 1
        plan.by_status[link.status or 'opened'] += 1
    return plan


def audit_detail(plan):
    """The audit row's text: the count, the connections, the repositories and the link ids (no credential, no URL)."""
    parts = []
    for connection_id in sorted(plan.moves):
        connection = plan.connections[connection_id]
        repositories = ', '.join(f'{ref} ({count})' for ref, count in sorted(plan.by_repository[connection_id].items()))
        parts.append(f'{len(plan.moves[connection_id])} link(s) to connection #{connection_id} ({connection.name}): '
                     f'{repositories}')
    status = ', '.join(f'{count} {name}' for name, count in sorted(plan.by_status.items()))
    detail = (f'Adopted {plan.count} older GitLab issue link(s) into the saved connection that serves their host '
              f'({status}). ' + '; '.join(parts) + f'. Link ids: {", ".join(str(i) for i in plan.link_ids)}.')
    if plan.skipped_count:
        detail += ' Left as they were: ' + ', '.join(
            f'{count} {SKIP_TEXT[reason]}' for reason, count in sorted(plan.skipped.items())) + '.'
    return detail


def adopt_gitlab_links(session, actor, expected, *, apply):
    """Plan the move; refuse (`CountMismatch`) when its size is not `expected`; with `apply`, set `connection_id` on every
    adopted link and commit that with one `issue_links_adopted` audit row naming `actor` (`commit_audited_transaction`:
    the change and its row are one fact). A dry run, or an apply with nothing to adopt, writes nothing. An apply needs
    `expected` (a `ValueError` without it). Returns the plan."""
    from models import IssueLink
    from utils.audit import commit_audited_transaction

    if apply and expected is None:
        raise ValueError('an apply needs the expected count')
    plan = plan_gitlab_adoption(session)
    if expected is not None and plan.count != expected:
        raise CountMismatch(plan.count, expected)
    if not apply or plan.count == 0:
        return plan
    try:
        for connection_id, link_ids in plan.moves.items():
            # `connection_id IS NULL` again: a link another process adopted since the read is not counted twice.
            result = session.execute(
                update(IssueLink).where(IssueLink.id.in_(link_ids), IssueLink.connection_id.is_(None))
                .values(connection_id=connection_id), execution_options={'synchronize_session': False})
            if result.rowcount != len(link_ids):
                raise CountMismatch(result.rowcount, len(link_ids))
    except Exception:
        session.rollback()
        raise
    only = next(iter(plan.moves)) if len(plan.moves) == 1 else None
    commit_audited_transaction(ADOPT_ACTION, target_type='integration_connection',
                               target_id=None if only is None else str(only), detail=audit_detail(plan),
                               session=session, actor=actor)
    return plan
