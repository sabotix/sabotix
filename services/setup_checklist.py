"""ONBOARD-01 part A: the setup checklist of a new installation (plans: onboard-01-first-run-and-setup).

What an administrator sets up after the installation is running, read from the installation as it is now. Nothing here
is a wizard and nothing blocks anything.

- **The state is the real state.** `evaluate()` stores nothing and writes nothing. Each item reads what the code that
  does the work reads: rows (`EXISTS`, a count), settings through `SettingsService`, the outbound registry's own
  answer for a path (`outbound_registry.evaluate`), the scan readiness rows, the AI review gate. An item that cannot be
  read is `unknown` ("Cannot be read"); the others are not affected and no exception text reaches the page (it is
  logged). There is no "done" flag anywhere: delete the last Project and its item is open again.
- **No outbound call, no connection test, no cluster client.** The test buttons stay on their own pages and the items
  link there. The readiness rows are read only in `runner` dispatch mode, where `check_readiness` builds no Kubernetes
  client, and only while no intel feed address is set (its registry row may ask the feed's registry for a token); in
  every other case the item says the switch is on and links to the Run scan page, which shows the rows.
- **Three groups.** `first_findings` (the dashboard address, a first Project, a first scan result) is what the card
  counts. `recommended` items may be "To do". `optional` items never are: AI review in particular is "Not set up" when
  off and nothing names a provider as required. `policy` and `branding` carry no state at all (an unchanged default is
  a valid decision, so there is nothing true to mark).
- **The card** (`card()`) is for another page to include (templates/setup/_card.html). It is None unless the person is
  an admin or a sec_admin, at least one `first_findings` item is known to be open, and the person has not asked not
  to see it. An installation whose three items are done therefore draws nothing. Its cost is one statement (two
  `EXISTS` in one SELECT), the dashboard address from the application cache (one `system_setting` lookup when the
  cache is cold) and, only while something is open, one primary-key lookup of the person's preference.
- **The only stored thing** is that preference: a `dashboard_user_hint` row (`CARD_KEY`, `dismissed`), per person, no
  migration. It is not audited: it changes one person's own view, not the installation (the rule of `hints.dismiss`).

Texts are built with eager `gettext` per call (several carry values); the titles are constant lazy strings.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from flask_babel import gettext, lazy_gettext

logger = logging.getLogger(__name__)

CARD_KEY = 'setup-card'

ADMIN = 'admin'
SEC_ADMIN = 'sec_admin'
#: Who the checklist, the card and its two actions are for.
STAFF = frozenset({ADMIN, SEC_ADMIN})
ADMIN_ONLY = frozenset({ADMIN})
#: A page every signed-in person may open (the link is still drawn only on the checklist, which is for STAFF).
ANYONE = None

GROUP_FIRST_FINDINGS = 'first_findings'
GROUP_RECOMMENDED = 'recommended'
GROUP_OPTIONAL = 'optional'
GROUPS = (GROUP_FIRST_FINDINGS, GROUP_RECOMMENDED, GROUP_OPTIONAL)
GROUP_LABELS = {
    GROUP_FIRST_FINDINGS: lazy_gettext('To see your first findings'),
    GROUP_RECOMMENDED: lazy_gettext('Recommended'),
    GROUP_OPTIONAL: lazy_gettext('Optional'),
}

DONE = 'done'
TODO = 'todo'
ATTENTION = 'attention'
NOT_SET = 'not_set'
INFO = 'info'
UNKNOWN = 'unknown'
STATUSES = (DONE, TODO, ATTENTION, NOT_SET, INFO, UNKNOWN)
#: `info` has no label on purpose: the item carries no state chip.
STATUS_LABELS = {
    DONE: lazy_gettext('Done'),
    TODO: lazy_gettext('To do'),
    ATTENTION: lazy_gettext('Needs attention'),
    NOT_SET: lazy_gettext('Not set up'),
    UNKNOWN: lazy_gettext('Cannot be read'),
}

#: The outbound paths (services/outbound_registry.py) the items read, each by the item that reads it.
SOURCE_CODE_PATHS = ('gitlab', 'scm_github', 'scm_azure_devops', 'scm_bitbucket')
THREAT_INTEL_PATHS = ('epss', 'kev', 'osv_advisories', 'intel_feed')
ISSUE_PATHS = ('github_issues', 'jira', 'azure_devops')
MAIL_PATH = 'smtp'
CHAT_PATH = 'chat_webhooks'
SIEM_PATH = 'siem'
OUTBOUND_KEYS = frozenset(SOURCE_CODE_PATHS + THREAT_INTEL_PATHS + ISSUE_PATHS + (MAIL_PATH, CHAT_PATH, SIEM_PATH))


@dataclass(frozen=True)
class Link:
    """Where an item is set up. `roles`: who may open the target (None: every signed-in person)."""

    label: str
    endpoint: str
    values: tuple = ()
    roles: Optional[frozenset] = STAFF

    def open_to(self, role) -> bool:
        return self.roles is None or role in self.roles


@dataclass(frozen=True)
class Item:
    key: str
    group: str
    status: str
    title: str
    detail: str = ''
    links: tuple = ()
    #: A guide page ('administration/settings'), for `doc_page_url`; None when the guide has no page for it.
    doc: Optional[str] = None
    #: Only an administrator can change what this item is about (a sec_admin reads "An administrator sets this up.").
    admin_sets: bool = False

    @property
    def status_label(self):
        label = STATUS_LABELS.get(self.status)
        return None if label is None else str(label)

    def links_for(self, role) -> tuple:
        """The links `role` may open: a role is never drawn a link its route refuses."""
        return tuple(link for link in self.links if link.open_to(role))

    def needs_admin(self, role) -> bool:
        """Whether `role` is told that an administrator sets this up: the item is the administrator's to change, or
        none of its targets opens for `role`."""
        if role == ADMIN:
            return False
        return self.admin_sets or bool(self.links and not self.links_for(role))


@dataclass(frozen=True)
class Card:
    """The card's numbers: how many of the `first_findings` items are done."""

    done: int
    total: int
    items: tuple = ()


class CannotRead(Exception):
    """A reader's own "this cannot be read" (an outbound path that answered UNKNOWN): the item turns `unknown`."""


def is_staff(user) -> bool:
    return getattr(user, 'role', None) in STAFF


# -- shared reads ------------------------------------------------------------------------------------------------------

def _resolve_settings(settings):
    if settings is not None:
        return settings
    from flask import current_app, has_app_context
    service = current_app.config.get('SETTINGS_SERVICE') if has_app_context() else None
    if service is None:
        from services.settings_service import SettingsService
        service = SettingsService()
    return service


def _settings_link(label, category, roles=STAFF):
    return Link(label, 'config.settings', (('category', category),), roles)


class _Reads:
    """The reads several items share, each made once per `evaluate()` and only when an item asks."""

    def __init__(self, session, settings, given_settings=None):
        self.session = session
        self.settings = settings
        #: What the caller passed (None: the application's own settings, whose dashboard address is cached).
        self.given_settings = given_settings
        self._outbound = None
        self._core = None
        self._counts = None

    @property
    def outbound(self) -> dict:
        """{path key: row} from the outbound registry, for the paths the items read."""
        if self._outbound is None:
            from services import outbound_registry
            rows = outbound_registry.evaluate(self.settings, keys=OUTBOUND_KEYS)
            self._outbound = {row['key']: row for row in rows}
        return self._outbound

    def states(self, keys) -> list:
        return [self.outbound[key]['state'] for key in keys if key in self.outbound]

    def any_on(self, keys) -> bool:
        """Whether one of the paths is on. None is on and one cannot be read: `CannotRead` (never a guess)."""
        from services.outbound_registry import ON, UNKNOWN as PATH_UNKNOWN
        states = self.states(keys)
        if ON in states:
            return True
        if PATH_UNKNOWN in states:
            raise CannotRead(', '.join(keys))
        return False

    @property
    def core(self) -> tuple:
        """(a Project exists, a scan result exists), in one statement."""
        if self._core is None:
            from sqlalchemy import exists, select
            from models.native import NativeProject, NativeTest
            row = self.session.execute(select(
                exists(select(NativeProject.id)).label('has_project'),
                exists(select(NativeTest.id)).label('has_scan'))).one()
            self._core = (bool(row.has_project), bool(row.has_scan))
        return self._core

    @property
    def counts(self) -> tuple:
        """(Products, Projects), in one statement; the checklist page only."""
        if self._counts is None:
            from sqlalchemy import func, select
            from models.native import NativeProduct, NativeProject
            row = self.session.execute(select(
                select(func.count()).select_from(NativeProduct).scalar_subquery().label('products'),
                select(func.count()).select_from(NativeProject).scalar_subquery().label('projects'))).one()
            self._counts = (int(row.products or 0), int(row.projects or 0))
        return self._counts


# -- the items ---------------------------------------------------------------------------------------------------------
# A reader returns (status, detail, links). It raises when it cannot read; `_read_item` turns that into `unknown`.

def _read_dashboard_url(reads, page):
    from services.outbound_registry import mask_credentials
    from services.settings_service import get_dashboard_url
    # The one reader (SET-05): the settings page's value (database, then environment), then the value the environment
    # gave at boot. `fallback=''`: the address the code falls back to is not an address anybody set. The page reads
    # the setting itself; the card takes the application's cached answer (the settings save clears it).
    url = str(get_dashboard_url(reads.settings if page else reads.given_settings, fallback='') or '').strip()
    links = (_settings_link(gettext('Application'), 'application'),)
    if url:
        return DONE, gettext('Links in e-mails and issues use %(url)s.', url=mask_credentials(url)), links
    return TODO, gettext('No address is set. Links in e-mails and issues point to a default address that does not '
                         'work.'), links


def _read_first_project(reads, page):
    has_project, _has_scan = reads.core
    if not has_project:
        return TODO, gettext('No Project exists yet. The steps create a Product, a Project, its scan definitions and a '
                             'CI token in order.'), (Link(gettext('Add the first Project'), 'onboarding.index'),)
    detail = ''
    if page:
        products, projects = reads.counts
        detail = gettext('Products: %(products)s. Projects: %(projects)s.', products=products, projects=projects)
    return DONE, detail, (Link(gettext('Project management'), 'config.config_products'),)


def _read_first_scan(reads, page):
    _has_project, has_scan = reads.core
    links = (Link(gettext('CI integration'), 'integration.wizard', roles=ANYONE),
             Link(gettext('Run scan'), 'manual_scans.run_scan_form', roles=ANYONE))
    if has_scan:
        return DONE, gettext('Scan results have arrived.'), links
    return TODO, gettext('No scan result has arrived. Upload a report from CI or start a scan here.'), links


def _read_people(reads, page):
    from sqlalchemy import func, or_, select
    from models.dashboard import User
    # A deactivated account cannot sign in (routes/config.py, the Users page).
    count = int(reads.session.execute(
        select(func.count()).select_from(User).where(or_(User.role.is_(None), User.role != 'deactivated'))).scalar() or 0)
    links = (Link(gettext('User management'), 'config.users'),)
    if count > 1:
        return DONE, gettext('%(count)s accounts can sign in.', count=count), links
    return TODO, gettext('Only your account exists. Add people, or map your Keycloak groups to roles.'), links


def _read_source_code(reads, page):
    links = (Link(gettext('Connections'), 'integration_connections.list_connections', roles=ADMIN_ONLY),)
    if reads.any_on(SOURCE_CODE_PATHS):
        return DONE, gettext('A source code host is connected.'), links
    return TODO, gettext('No source code host is connected. Scans of private repositories, repository discovery and '
                         'issues need one.'), links


def _readiness_may_reach_out(settings) -> bool:
    """Whether `check_readiness` could ask another host even in `runner` mode: its `registry_front` row asks the intel
    feed's registry for a token (`registry_front_service.token_probe`) when the runner image or Trivy's databases come
    from there. That row exists only while an intel feed address is set, so with one set the readiness rows are left
    to the Run scan page. An installation without an intel feed (the open edition) never takes this branch."""
    from services import registry_front_service
    return bool(registry_front_service.front_host(settings))


def _read_run_scan(reads, page):
    from services import manual_scan_service as ms
    scans = ms.ManualScanSettings(reads.settings)
    links = (_settings_link(gettext('Scans'), 'scans'),
             Link(gettext('Runners'), 'scan_runners.list_runners', roles=ADMIN_ONLY))
    if not scans.enabled:
        return NOT_SET, gettext('Run scan is off. Reports uploaded from CI work without it.'), links
    if scans.dispatch_mode != ms.DISPATCH_MODE_RUNNER or _readiness_may_reach_out(reads.settings):
        # `direct`: the readiness rows ask the Kubernetes API; with an intel feed address they may ask its registry.
        # Neither from this page: the Run scan page shows them.
        return (DONE, gettext('Run scan is on.'),
                links + (Link(gettext('Run scan'), 'manual_scans.run_scan_form', roles=ANYONE),))
    from services import scan_readiness_service
    rows = scan_readiness_service.check_readiness(reads.session, settings=scans)['checks']
    for wanted in ('blocked', 'unknown', 'warning'):
        for row in rows:
            if row.get('status') == wanted:
                # The row's own sentence, already in the viewer's language; its short one where it has one.
                detail = str(row.get('summary') or '') or \
                    ' '.join(str(part) for part in (row.get('detail'), row.get('remediation')) if part)
                return ATTENTION, detail, links
    return DONE, gettext('Run scan is on.'), links


def _read_threat_intel(reads, page):
    links = (Link(gettext('Vuln intelligence'), 'config.config_vuln_intel'),)
    if reads.any_on(THREAT_INTEL_PATHS):
        return DONE, gettext('Automatic downloads are on.'), links
    from sqlalchemy import exists, select
    from models.native import NativeVulnIntel
    if reads.session.execute(select(exists(select(NativeVulnIntel.cve)))).scalar():
        return DONE, gettext('Threat intelligence data is present. Automatic downloads are off.'), links
    from services import intel_onboarding_service
    if intel_onboarding_service.question_is_open(reads.settings):
        # INTEL-ON-01: the checklist page draws that question above its items.
        return TODO, gettext('Automatic downloads are off. EPSS scores and KEV marks stay empty until you answer the '
                             'question at the top of this page or upload the files.'), links
    return TODO, gettext('Automatic downloads are off. EPSS scores and KEV marks stay empty until you turn them on or '
                         'upload the files.'), links


def _read_mail(reads, page):
    from services.outbound_registry import NOT_CONFIGURED, ON, UNKNOWN as PATH_UNKNOWN
    row = reads.outbound[MAIL_PATH]
    links = (_settings_link(gettext('Mail'), 'mail'), _settings_link(gettext('Application'), 'application'))
    if row['state'] == PATH_UNKNOWN:
        raise CannotRead(MAIL_PATH)
    if row['state'] == NOT_CONFIGURED:
        return TODO, gettext('No mail server is set. Nothing is sent by e-mail: reports, notifications and approval '
                             'requests stay in the dashboard.'), links
    if row['state'] == ON:
        return DONE, gettext('E-mails are sent through %(server)s.', server=row['destination']), links
    return ATTENTION, gettext('A mail server is set, but Application mode is development: e-mails and chat messages '
                              'are written to the log and not sent.'), links


def _read_ci_token(reads, page):
    from sqlalchemy import exists, select
    from models.dashboard import ApiToken
    from services.api_token_service import unexpired_clause
    links = (Link(gettext('API tokens'), 'config.api_tokens'), Link(gettext('Import API'), 'help.api_v3', roles=ANYONE))
    usable = select(ApiToken.id).where(ApiToken.is_active.is_(True), unexpired_clause())
    if reads.session.execute(select(exists(usable))).scalar():
        return DONE, gettext('An API token exists.'), links
    return TODO, gettext('No API token exists. CI needs one to upload reports.'), links


def _read_ai_review(reads, page):
    from services.settings_service import parse_bool
    links = (_settings_link(gettext('AI review'), 'ai-review'),)
    if not parse_bool(reads.settings.get('AI_REVIEW_ENABLED'), False, key='AI_REVIEW_ENABLED'):
        return NOT_SET, gettext('Off. Nothing is sent to a model, and people triage every finding. Every other part of '
                                'the dashboard works without it.'), links
    # The gate every AI review call passes (switch, licence, a usable provider); it reads settings only.
    from services.ai_review_service import should_trigger_ai_review
    if should_trigger_ai_review():
        return DONE, gettext('On. Findings are sent to the provider you connected.'), links
    return ATTENTION, gettext('On, but no provider can be used right now, so nothing is sent to a model.'), links


def _gitlab_issues_connected(reads) -> bool:
    """A GitLab connection with Issues on. The outbound registry has one GitLab row for repositories and issues
    together, so the three issue paths alone would call a GitLab-only installation "not connected"."""
    from services.integrations import connections
    return bool(connections.enabled('issues', provider='gitlab', settings=reads.settings))


def _read_issue_tracker(reads, page):
    links = (Link(gettext('Connections'), 'integration_connections.list_connections', roles=ADMIN_ONLY),
             Link(gettext('Issue rules'), 'issue_rules.list_rules'))
    if _gitlab_issues_connected(reads) or reads.any_on(ISSUE_PATHS):
        return DONE, gettext('An issue tracker is connected.'), links
    return NOT_SET, gettext('Not connected. Findings are assigned and followed in the dashboard.'), links


def _read_chat(reads, page):
    from services.outbound_registry import NOT_CONFIGURED, ON, UNKNOWN as PATH_UNKNOWN
    state = reads.outbound[CHAT_PATH]['state']
    if state == PATH_UNKNOWN:
        raise CannotRead(CHAT_PATH)
    if state == NOT_CONFIGURED:
        return NOT_SET, gettext("No Slack or Teams webhook is set. They are set in a Project's settings."), ()
    if state == ON:
        return DONE, gettext('A Slack or Teams webhook is set on at least one Project.'), ()
    return ATTENTION, gettext('A Slack or Teams webhook is set, but Application mode is development: chat messages '
                              'are written to the log and not sent.'), (
        _settings_link(gettext('Application'), 'application'),)


def _read_siem(reads, page):
    links = (_settings_link('SIEM', 'siem'),)
    if reads.any_on((SIEM_PATH,)):
        return DONE, gettext('Events are forwarded to a SIEM.'), links
    return NOT_SET, gettext('Events are not forwarded to a SIEM.'), links


def _read_policy(reads, page):
    # Migration 011 seeds the instance SLA policy (Critical 7, High 30, Medium 90, Low 180 days) and the first
    # migration a default prioritization engine, so a new installation has both before anyone opens these pages.
    return INFO, gettext('The built-in rules apply until you change them.'), (
        Link(gettext('Prioritization'), 'config.prioritization_engines'),
        Link(gettext('SLA overrides'), 'config.sla_index'))


def _read_branding(reads, page):
    return INFO, gettext('Change the name, logo and banner shown on every page.'), (
        _settings_link(gettext('Instance branding'), 'branding', roles=ADMIN_ONLY),)


@dataclass(frozen=True)
class _Spec:
    key: str
    group: str
    title: object               # constant lazy string
    reader: str                 # the reader's name in this module, looked up per call
    doc: Optional[str] = None
    admin_sets: bool = False


#: Every item, in the order the page draws them. The first three are `first_findings`: what the card counts.
SPECS = (
    _Spec('dashboard_url', GROUP_FIRST_FINDINGS, lazy_gettext('Dashboard address'), '_read_dashboard_url',
          doc='administration/settings', admin_sets=True),
    _Spec('first_project', GROUP_FIRST_FINDINGS, lazy_gettext('First Product and Project'), '_read_first_project',
          doc='projects/customer-onboarding'),
    _Spec('first_scan', GROUP_FIRST_FINDINGS, lazy_gettext('First scan result'), '_read_first_scan',
          doc='scans/getting-scans-in'),
    _Spec('people', GROUP_RECOMMENDED, lazy_gettext('People and roles'), '_read_people',
          doc='administration/users-and-authentication'),
    _Spec('source_code', GROUP_RECOMMENDED, lazy_gettext('Source code connection'), '_read_source_code',
          doc='integrations/overview', admin_sets=True),
    _Spec('run_scan', GROUP_RECOMMENDED, lazy_gettext('Run scan'), '_read_run_scan', doc='scans/manual-scans'),
    _Spec('threat_intel', GROUP_RECOMMENDED, lazy_gettext('Threat intelligence'), '_read_threat_intel',
          doc='threat-intel/sources-and-feed'),
    _Spec('mail', GROUP_RECOMMENDED, lazy_gettext('E-mail'), '_read_mail',
          doc='administration/mail-siem-and-mode', admin_sets=True),
    _Spec('ci_token', GROUP_RECOMMENDED, lazy_gettext('API token for CI'), '_read_ci_token',
          doc='administration/api-tokens'),
    _Spec('ai_review', GROUP_OPTIONAL, lazy_gettext('AI review'), '_read_ai_review',
          doc='administration/ai-review-settings'),
    _Spec('issue_tracker', GROUP_OPTIONAL, lazy_gettext('Issue tracker'), '_read_issue_tracker',
          doc='integrations/issues-and-tracker-sync', admin_sets=True),
    _Spec('chat', GROUP_OPTIONAL, lazy_gettext('Chat notifications'), '_read_chat'),
    _Spec('siem', GROUP_OPTIONAL, lazy_gettext('SIEM forwarding'), '_read_siem',
          doc='administration/mail-siem-and-mode'),
    _Spec('policy', GROUP_OPTIONAL, lazy_gettext('SLA and priority rules'), '_read_policy'),
    _Spec('branding', GROUP_OPTIONAL, lazy_gettext('Name and logo'), '_read_branding',
          doc='administration/branding-and-language', admin_sets=True),
)
ITEM_KEYS = tuple(spec.key for spec in SPECS)
FIRST_FINDINGS_KEYS = tuple(spec.key for spec in SPECS if spec.group == GROUP_FIRST_FINDINGS)


def _read_item(spec, reads, page) -> Item:
    """The item for `spec`. A reader that raises makes it `unknown`; the text of the exception goes to the log only."""
    try:
        status, detail, links = globals()[spec.reader](reads, page)
    except Exception as exc:
        if isinstance(exc, CannotRead):
            logger.info('[SETUP] %s cannot be read: the outbound registry could not read %s.', spec.key, exc)
        else:
            logger.warning('[SETUP] %s cannot be read.', spec.key, exc_info=True)
        _recover(reads.session, exc)
        return Item(spec.key, spec.group, UNKNOWN, str(spec.title), doc=spec.doc, admin_sets=spec.admin_sets)
    return Item(spec.key, spec.group, status, str(spec.title), str(detail or ''), tuple(links), spec.doc,
                spec.admin_sets)


def _recover(session, exc):
    """A failed statement leaves the PostgreSQL transaction aborted: roll it back so the next item and the rest of the
    page can read. These are read-only pages; a failure that is not the database's leaves the transaction alone."""
    from sqlalchemy.exc import SQLAlchemyError
    if not isinstance(exc, SQLAlchemyError):
        return
    try:
        session.rollback()
    except Exception:
        logger.warning('[SETUP] the rollback after a failed read also failed.', exc_info=True)


def evaluate(session, settings=None) -> list:
    """Every item (`SPECS` order) as it is now. Reads only: nothing is written and nothing leaves the installation."""
    reads = _Reads(session, _resolve_settings(settings), settings)
    return [_read_item(spec, reads, True) for spec in SPECS]


def first_findings(session, settings=None) -> list:
    """The three items the card counts, cheaply: one statement for the two `EXISTS`, and the dashboard address (the
    application's cached answer when `settings` is None). No counts, no outbound registry, no readiness rows."""
    reads = _Reads(session, _resolve_settings(settings), settings)
    return [_read_item(spec, reads, False) for spec in SPECS if spec.group == GROUP_FIRST_FINDINGS]


def by_group(items) -> list:
    """[(group, label, [item, …])] in `GROUPS` order, for the page."""
    return [(group, str(GROUP_LABELS[group]), [item for item in items if item.group == group]) for group in GROUPS]


# -- the card ----------------------------------------------------------------------------------------------------------

def card_dismissed(session, user) -> bool:
    """Whether `user` asked not to see the card. A preference that cannot be read counts as "do not show": a card is
    never drawn on a guess."""
    from sqlalchemy import select
    from models.dashboard import UserHint
    try:
        return bool(session.execute(
            select(UserHint.dismissed).where(UserHint.user_id == user.id, UserHint.hint_key == CARD_KEY)).scalar())
    except Exception as exc:
        logger.warning('[SETUP] the card preference cannot be read.', exc_info=True)
        _recover(session, exc)
        return True


def card(session, user, settings=None) -> Optional[Card]:
    """The card for `user`, or None: not an admin or sec_admin; no `first_findings` item is known to be open (all
    done, or unreadable); or the person asked not to see it. None means the including page draws nothing."""
    if not is_staff(user):
        return None
    items = first_findings(session, settings)
    if not any(item.status == TODO for item in items):
        return None
    if card_dismissed(session, user):
        return None
    return Card(done=sum(1 for item in items if item.status == DONE), total=len(items), items=tuple(items))


def dismiss_card(user):
    """"Do not show this card", for one person. One statement, so two tabs cannot collide on the primary key."""
    from sqlalchemy.dialects.postgresql import insert
    from models import db
    from models.dashboard import UserHint
    now = datetime.now(timezone.utc).replace(tzinfo=None)      # the column is naive UTC
    db.session.execute(
        insert(UserHint).values(user_id=user.id, hint_key=CARD_KEY, shown_at=now, dismissed=True)
        .on_conflict_do_update(index_elements=[UserHint.user_id, UserHint.hint_key], set_={'dismissed': True}))
    db.session.commit()


def restore_card(user):
    """Show the card again (while something is open): the preference row goes away."""
    from sqlalchemy import delete
    from models import db
    from models.dashboard import UserHint
    db.session.execute(delete(UserHint).where(UserHint.user_id == user.id, UserHint.hint_key == CARD_KEY)
                       .execution_options(synchronize_session=False))
    db.session.commit()
