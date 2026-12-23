"""The sidebar menu as one registry (NAV-01; internal plan NAV-01).

`SIDEBAR` lists every section and item in the order the sidebar draws them; `templates/partials/sidebar.html` renders
what `build_sidebar()` returns for the current request. Part 1 moved the hand-written menu of templates/base.html here
unchanged; part 2 gave it the structure of plan §3: Work, Inventory, Scans, Operations, Analytics, Governance as flat
lists, and Settings, Integrations and Administration as collapsible groups; part 3 folded the manager's separate
read-only group into those three (K6), moved Data sources to the footer (K4) and added Licence (K5). The template
keeps the markup, this file keeps the decisions:

- `Item.endpoint` and `Item.values` build the href; `Item.url` names the builder: `nav_url` (carries `?month`),
  `metrics_url` (carries the metrics filters) or plain `url_for`.
- Visibility: `roles` (the signed-in person's `role`) and `when` (a predicate on `NavState`); both must pass. A
  section's own `roles`/`when` hide all of it. They follow the target route's own guard: a role never sees a link
  its route refuses (tests/test_nav_01_sections.py opens every link as every role).
- Active: an item is active when the request's endpoint is one of `active_endpoints` (default: the item's own
  endpoint), starts with one of `active_prefixes`, contains one of `active_substrings`, or `active_when` says so. For an
  item with `children` (a collapsible group) "active" means "open"; `toggle_active` says whether the toggle itself also
  carries the `active` class.
- `active_mark` is how a child of a group shows it is the current page: the `active` class, the accent `style`, or
  `aria-current` plus that style. A flat item carries the `active` class and `aria-current`.
- `badge` names a count the template passes in (`my_queue_count`); a count of 0 draws no badge.
- `read_only_mark` (part 3, K6): a page the read-only role (manager) may open but not change draws a "Read only" chip
  for that role; the others see the same link without it.
- `FOOTER` holds the links of the sidebar's footer row (part 3, K4: Data sources), drawn by templates/base.html from
  `build_footer()`; they follow the same visibility and active rules as the menu.

Labels are `lazy_gettext`; their Turkish is in the catalogue (docs/i18n-glossary.md). `build_sidebar()`
turns them into text per request; nothing translated is cached here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from flask_babel import lazy_gettext

ADMIN = 'admin'
SEC_ADMIN = 'sec_admin'
PO = 'po'
USER = 'user'

STAFF = frozenset({ADMIN, SEC_ADMIN})
STAFF_AND_PO = frozenset({ADMIN, SEC_ADMIN, PO})

MARK_CLASS = 'class'
MARK_STYLE = 'style'
MARK_ARIA = 'aria'

URL_NAV = 'nav'
URL_METRICS = 'metrics'
URL_PLAIN = 'plain'


@dataclass(frozen=True)
class NavState:
    """What a menu decision reads: the request's endpoint, blueprint and view args, and the person's role."""

    endpoint: str = ''
    blueprint: str = ''
    view_args: dict = field(default_factory=dict)
    role: Optional[str] = None
    read_only_role: bool = False
    reads_everything: bool = False
    #: NAV-DEPUPD-01: the Dependency updates switch. True by default so a state built without a request (a test, a
    #: render outside one) lists every item; `current_state` fills the real answer.
    dependency_updates_on: bool = True
    #: OSS-01: a licence is installed or the deployment requires one (`licence_service.in_force`). True by default for
    #: the same reason; `current_state` fills the real answer, for the roles that have a Licence item.
    licence_in_force: bool = True
    #: SITE-01: which pages the person may open at all, asked with (endpoint, values). None (no limit) for everybody but the
    #: shared account of a public demo, whose menu leaves out what services/demo_mode.py refuses.
    page_open: Optional[Callable] = None

    @property
    def category(self):
        return (self.view_args or {}).get('category')


Predicate = Callable[[NavState], bool]


@dataclass(frozen=True)
class Item:
    label: object
    endpoint: Optional[str] = None
    values: tuple = ()
    url: str = URL_NAV
    icon: Optional[str] = None
    title: object = None
    roles: Optional[frozenset] = None
    when: Optional[Predicate] = None
    active_endpoints: Optional[tuple] = None
    active_prefixes: tuple = ()
    active_substrings: tuple = ()
    active_when: Optional[Predicate] = None
    active_mark: str = MARK_CLASS
    badge: Optional[str] = None
    read_only_mark: bool = False
    children: tuple = ()
    group_id: Optional[str] = None
    toggle_active: bool = True

    def visible(self, state: NavState) -> bool:
        if state.page_open is not None and self.endpoint and not state.page_open(self.endpoint, dict(self.values)):
            return False
        return _visible(self.roles, self.when, state)

    def is_active(self, state: NavState) -> bool:
        ep = state.endpoint
        endpoints = (self.endpoint,) if self.active_endpoints is None else self.active_endpoints
        if ep and ep in endpoints:
            return True
        if ep and any(ep.startswith(p) for p in self.active_prefixes):
            return True
        if ep and any(s in ep for s in self.active_substrings):
            return True
        return bool(self.active_when and self.active_when(state))


@dataclass(frozen=True)
class Section:
    title: object
    items: tuple
    roles: Optional[frozenset] = None
    when: Optional[Predicate] = None

    def visible(self, state: NavState) -> bool:
        return _visible(self.roles, self.when, state)


def _visible(roles, when, state):
    if roles is not None and state.role not in roles:
        return False
    return not (when is not None and not when(state))


def _writer(state):
    """KC-03: a read-only role (manager) gets no queue and no scan forms."""
    return not state.read_only_role


def _reads_everything(state):
    return state.reads_everything


def _dependency_updates_on(state):
    """NAV-DEPUPD-01: the Dependency updates item is listed while its switch is on."""
    return state.dependency_updates_on


def _licence_in_force(state):
    """OSS-01: the Licence item is listed while a licence is part of the installation (installed, or required). An
    installation with neither has nothing to read there; the page itself stays at its address."""
    return state.licence_in_force


def _settings_page(category):
    return lambda s: s.endpoint == 'config.settings' and s.category == category


def _settings_item(label, category, icon, roles=None, reader=True):
    """A settings category page. `reader`: the route is `settings_reader_required`, so the read-only manager opens it
    too and sees the "Read only" chip; `roles=` narrows it where the category is closed to the manager."""
    return Item(label, 'config.settings', values=(('category', category),), icon=icon, roles=roles,
                active_endpoints=(), active_when=_settings_page(category), active_mark=MARK_STYLE,
                read_only_mark=reader and roles is None)


def _sub(label, endpoint, icon, roles=None, reader=False, **active):
    """A child of a collapsible group: nav_url, the accent style when current. `reader`: see `_settings_item`; a
    page without it is for `roles` (the section lets admin, sec_admin and the manager in, so name STAFF)."""
    return Item(label, endpoint, icon=icon, roles=roles, active_mark=MARK_STYLE, read_only_mark=reader, **active)


def _group(label, icon, group_id, children):
    """A collapsible group (K2: only Settings, Integrations and Administration): open, and its toggle marked, while
    one of its children is the current page."""
    return Item(label, icon=icon, group_id=group_id, active_endpoints=(),
                active_when=lambda s: any(c.is_active(s) for c in children), children=children)


def _on_report_schedules(s):
    return s.endpoint.startswith('reports.scan_report_schedule')


def _on_parsers(s):
    return s.endpoint.startswith('config.') and 'parser' in s.endpoint


# NAV-01 part 2 (plan §3, §4; K1-K3, K7, K8). Every `roles`/`when` below is the target route's own guard, or narrower:
# a role never sees a link its route refuses (routes/config.py `config_viewer_required` and `security_config_required`
# are admin and sec_admin, `admin_required` admin only; `settings_reader_required` adds the read-only manager).
SIDEBAR = (
    # K7: the daily work of a person, in the order a day goes.
    Section(lazy_gettext('Work'), (
        Item(lazy_gettext('My Security'), 'dashboard.developer_home', icon='house', roles=frozenset({USER})),
        Item(lazy_gettext('Weekly brief'), 'dashboard.secadmin_brief', icon='newspaper', when=_reads_everything),
        # KC-03: a read-only role (manager) has no queue; the page would be empty.
        Item(lazy_gettext('My queue'), 'dashboard.my_queue', icon='inbox', when=_writer, badge='my_queue_count'),
        Item(lazy_gettext('Triage queue'), 'dashboard.triage_queue', icon='triangle-alert', roles=STAFF_AND_PO),
        # Work an automated check could not finish; scope-filtered in the route.
        Item(lazy_gettext('Review queue'), 'dashboard.review_queue', icon='clipboard-list', when=_writer),
        Item(lazy_gettext('Findings'), 'dashboard.all_findings', icon='bug'),
    )),
    Section(lazy_gettext('Inventory'), (
        Item(lazy_gettext('Products'), 'dashboard.list_products', icon='boxes',
             title=lazy_gettext('Products & Groups')),
        Item(lazy_gettext('Projects'), 'dashboard.index', icon='git-fork',
             title=lazy_gettext('Projects & Repositories')),
        # INV-01 part 2: where a package is installed; the rows are the viewer's granted projects only.
        Item(lazy_gettext('Components'), 'components.component_search', icon='package-open',
             active_endpoints=('components.component_search', 'components.component_coverage')),
        # INTG-13: the page scopes itself to the reader's Projects, so every signed-in user may open it.
        # NAV-DEPUPD-01: no item while the switch is off; the page stays reachable by its address and says it is off.
        Item(lazy_gettext('Dependency updates'), 'renovate.renovate_dashboard', icon='git-merge',
             when=_dependency_updates_on),
        # The route lets every signed-in person in and scopes the list; a developer manages nothing there.
        Item(lazy_gettext('Project management'), 'config.config_products', icon='folder-tree', roles=STAFF_AND_PO,
             active_endpoints=('config.config_products', 'config.config_environments', 'config.config_findings')),
        Item(lazy_gettext('Repository discovery'), 'config.discover_projects', icon='folder-open', roles=STAFF),
    )),
    # K2: a flat list. KC-03: starting and wiring scans is for a role that writes; a manager gets the history only.
    Section(lazy_gettext('Scans'), (
        # Owner, 2026-10-24: Run scan first, the action people come for; the history follows.
        Item(lazy_gettext('Run scan'), 'manual_scans.run_scan_form', url=URL_PLAIN, icon='zap', when=_writer),
        Item(lazy_gettext('Scan history'), 'manual_scans.list_jobs', url=URL_PLAIN, icon='history',
             active_endpoints=('manual_scans.list_jobs', 'manual_scans.job_detail')),
        Item(lazy_gettext('Schedules'), 'manual_scans.schedules', url=URL_PLAIN, icon='calendar-days', when=_writer),
        Item(lazy_gettext('CI integration'), 'integration.wizard', url=URL_PLAIN, icon='git-branch', when=_writer,
             active_endpoints=(), active_when=lambda s: s.blueprint == 'integration'),
        Item(lazy_gettext('API integration'), 'manual_scans.api_guide', url=URL_PLAIN, icon='code', when=_writer),
        Item(lazy_gettext('Import API'), 'help.api_v3', url=URL_PLAIN, icon='file-up', when=_writer),
    )),
    # K1: the pages that watch the scans and the jobs run (owner, 2026-10-23).
    Section(lazy_gettext('Operations'), (
        # CIH-01 part 1: which project's CI upload stopped or was refused; the viewer's granted projects only.
        Item(lazy_gettext('CI upload health'), 'ci_upload_health.uploads', url=URL_PLAIN, icon='upload'),
        Item(lazy_gettext('Scan coverage'), 'config.scan_coverage', icon='target', roles=STAFF),
        Item(lazy_gettext('Scan streams'), 'config.scan_streams', icon='git-branch', roles=STAFF,
             active_endpoints=(), active_substrings=('scan_stream',)),
        Item(lazy_gettext('Job health'), 'config.job_health', icon='activity', roles=STAFF),
        Item(lazy_gettext('Retroactive actions'), 'config_retro.index', icon='rotate-ccw-clock', roles=STAFF,
             active_endpoints=(), active_prefixes=('config_retro.',)),
    )),
    # K3: the reports joined Analytics. MCON-05: `metrics_url` carries only the filters the target page takes.
    # INTG-01 follow-up, RPT-01, RPT-04: the report pages have no role test; each scopes itself.
    Section(lazy_gettext('Analytics'), (
        Item(lazy_gettext('Security posture'), 'dashboard.metrics_posture', url=URL_METRICS, icon='shield'),
        Item(lazy_gettext('Security flow'), 'dashboard.metrics_flow', url=URL_METRICS, icon='trending-up'),
        Item(lazy_gettext('Operations metrics'), 'dashboard.metrics_operations', url=URL_METRICS, icon='chart-line',
             when=_reads_everything),
        Item(lazy_gettext('Team leaderboard'), 'performance.leaderboard_page', icon='trophy'),
        Item(lazy_gettext('Developer profiles'), 'developer.developer_list', icon='badge-check', roles=STAFF,
             active_endpoints=(), active_prefixes=('developer.',)),
        Item(lazy_gettext('Issue tracking'), 'reports.issues', url=URL_PLAIN, icon='list-todo'),
        Item(lazy_gettext('Scan reports'), 'reports.scan_reports', url=URL_PLAIN, icon='file-down',
             active_endpoints=(),
             active_when=lambda s: s.endpoint.startswith('reports.scan_report') and not _on_report_schedules(s)),
        Item(lazy_gettext('Report schedules'), 'reports.scan_report_schedules', url=URL_PLAIN,
             icon='calendar-check', active_endpoints=(), active_when=_on_report_schedules),
    )),
    Section(lazy_gettext('Governance'), (
        Item(lazy_gettext('Risk acceptances'), 'projects.risk_acceptances_list', icon='file-pen',
             active_endpoints=(), active_substrings=('risk_acceptances',)),
        Item(lazy_gettext('False positives'), 'projects.false_positives_list', icon='ghost',
             active_endpoints=(), active_substrings=('false_positives',)),
        Item(lazy_gettext('Security standards'), 'standards.owasp_index', icon='shield-alert',
             active_endpoints=(), active_substrings=('standards',)),
        # The route lets every signed-in person in and scopes the rules to their Projects; a developer owns none.
        Item(lazy_gettext('Auto risk rules'), 'config.config_rules', icon='shield', roles=STAFF_AND_PO),
        Item(lazy_gettext('Awaiting-fix acceptances'), 'config.no_fix_auto_ra_dashboard', icon='bot', roles=STAFF),
        Item(lazy_gettext('SLA overrides'), 'config.sla_index', icon='hourglass', roles=STAFF),
        Item(lazy_gettext('Prioritization'), 'config.prioritization_engines', icon='sliders-horizontal', roles=STAFF),
        Item(lazy_gettext('Open-source licences'), 'oss_licence_policy.config', icon='scroll', roles=STAFF,
             active_endpoints=(), active_prefixes=('oss_licence_policy.',)),
        # INV-03 part 2: the security team's own advisories.
        Item(lazy_gettext('Internal advisories'), 'internal_advisories.index', icon='triangle-alert', roles=STAFF,
             active_endpoints=(), active_prefixes=('internal_advisories.',)),
    )),
    # K2: the three groups that are opened seldom stay collapsible. K6 (part 3): the manager reads the settings pages
    # in these same groups, each with a "Read only" chip; a section lets admin, sec_admin and the manager in
    # (`_reads_everything`), and an item without `roles` is a page the manager may open (`settings_reader_required`),
    # an item with `roles=STAFF` one it may not.
    Section(lazy_gettext('Settings'), (
        _group(lazy_gettext('Settings'), 'settings', 'settingsSubmenu', (
            _settings_item(lazy_gettext('Application'), 'application', icon='sliders-horizontal'),
            _settings_item(lazy_gettext('Scans'), 'scans', icon='flask-conical'),
            # RUNNER-01 part 1.2: the scan runners of this installation, admin only (routes/scan_runners.py answers 403 to
            # every other role).
            _sub(lazy_gettext('Runners'), 'scan_runners.list_runners', icon='cpu', roles=frozenset({ADMIN}),
                 active_endpoints=(), active_prefixes=('scan_runners.',)),
            # K8: was "Universal parsers".
            _sub(lazy_gettext('Parsers'), 'config.list_parsers', icon='code-xml', roles=STAFF, active_endpoints=(),
                 active_when=_on_parsers),
            _sub(lazy_gettext('Vuln intelligence'), 'config.config_vuln_intel', icon='bug', roles=STAFF),
            _settings_item(lazy_gettext('Advisory'), 'advisory', icon='shield-check'),
            _settings_item(lazy_gettext('AI review'), 'ai-review', icon='bot'),
        )),
    ), when=_reads_everything),
    Section(lazy_gettext('Integrations'), (
        _group(lazy_gettext('Integrations'), 'plug', 'integrationsSubmenu', (
            # INTG-03 part B: the integration connections, admin only (U4 a). Was "Integrations" (plan §4).
            _sub(lazy_gettext('Connections'), 'integration_connections.list_connections', icon='plug',
                 roles=frozenset({ADMIN}), active_endpoints=(), active_prefixes=('integration_connections.',)),
            # INTG-12 part B: the issue rules, admin and sec_admin (a Project's owners use Project Settings).
            _sub(lazy_gettext('Issue rules'), 'issue_rules.list_rules', icon='list-checks', roles=STAFF,
                 active_endpoints=(), active_prefixes=('issue_rules.',)),
            _settings_item(lazy_gettext('Mail'), 'mail', icon='send'),
            _settings_item('SIEM', 'siem', icon='network'),
            _sub(lazy_gettext('Package registries'), 'config.package_registries', icon='server', roles=STAFF,
                 active_endpoints=(), active_substrings=('package_registr',)),
            _sub(lazy_gettext('API tokens'), 'config.api_tokens', icon='key', roles=STAFF),
            _sub(lazy_gettext('Connected features'), 'config.connected_features', icon='globe', reader=True),
        )),
    ), when=_reads_everything),
    Section(lazy_gettext('Administration'), (
        _group(lazy_gettext('Administration'), 'user-shield', 'adminSubmenu', (
            # ONBOARD-01 part A: what the installation has set up, read from its state (routes/setup.py: admin and
            # sec_admin; everyone else gets 403).
            _sub(lazy_gettext('Setup checklist'), 'setup.index', icon='clipboard-check', roles=STAFF),
            _sub(lazy_gettext('User management'), 'config.users', icon='users-round', roles=STAFF),
            _sub(lazy_gettext('Team management'), 'teams.list_teams', icon='users', roles=STAFF,
                 active_endpoints=(), active_substrings=('teams',)),
            _settings_item(lazy_gettext('Authentication'), 'authentication', icon='lock'),
            _settings_item(lazy_gettext('Instance branding'), 'branding', icon='id-card', roles=frozenset({ADMIN})),
            # K5 (part 3): the licence page was reached only from the settings card. Admin and sec_admin install and
            # read it (routes/licence.py MANAGER_ROLES); anyone else gets a note only while the installation is locked.
            # OSS-01: and only while a licence is in force (installed, or required); the page stays reachable by address.
            _sub(lazy_gettext('Licence'), 'licence.page', icon='key', roles=STAFF, active_endpoints=(),
                 active_prefixes=('licence.',), when=_licence_in_force),
            _sub(lazy_gettext('Audit log'), 'config.audit_log', icon='clipboard-list', roles=STAFF),
        )),
    ), when=_reads_everything),
)

# K4 (part 3): the links of the sidebar's footer row, beside What's new. INT-07: the open data sources and their
# licences, for every signed-in user.
FOOTER = (
    Item(lazy_gettext('Data sources'), 'data_sources.index', icon='scroll'),
)


def iter_items(sections=SIDEBAR, footer=FOOTER):
    """Every item and child in drawing order, groups included (a group has no endpoint), then the footer's."""
    for section in sections:
        for item in section.items:
            yield item
            yield from item.children
    yield from footer


def _resolve(item, state, badges):
    count = badges.get(item.badge) if item.badge else None
    return {
        'label': str(item.label),
        'title': str(item.title) if item.title is not None else None,
        'endpoint': item.endpoint,
        'values': dict(item.values),
        'url': item.url,
        'icon': item.icon,
        'active': item.is_active(state),
        'mark': item.active_mark,
        'badge': count if count and count > 0 else None,
        'read_only': bool(item.read_only_mark and state.read_only_role),
        'group_id': item.group_id,
        'toggle_active': item.toggle_active,
        'children': [_resolve(c, state, badges) for c in item.children if c.visible(state)],
    }


def build_sidebar(state: NavState, badges=None, sections=SIDEBAR):
    """The visible sections for `state`, with text and active flags resolved, in drawing order. A group none of whose
    children the person may see is not drawn, and neither is a section left with nothing."""
    badges = badges or {}
    out = []
    for section in sections:
        if not section.visible(state):
            continue
        items = [_resolve(item, state, badges) for item in section.items if item.visible(state)]
        items = [i for i in items if not i['group_id'] or i['children']]
        if items:
            out.append({'title': str(section.title), 'items': items})
    return out


def build_footer(state: NavState, footer=FOOTER):
    """The visible footer links for `state`, resolved like menu items."""
    return [_resolve(item, state, {}) for item in footer if item.visible(state)]


#: NAV-DEPUPD-01: the switch the menu follows, and the app-cache entry that keeps it from costing a query on every
#: page. A save or reset of the switch drops the entry (`invalidates` of its spec in setting_registry); a value
#: changed any other way shows within the TTL.
DEPENDENCY_UPDATES_SWITCH = 'RENOVATE_REFRESH_ENABLED'
_SWITCH_CACHE_KEY = 'nav:dependency_updates_on'
_SWITCH_CACHE_TTL = 60


def dependency_updates_on():
    """Whether the Dependency updates switch is on, for the menu. Only the switch decides, the rule the page itself
    uses (`routes.renovate.renovate_refresh_enabled`): the Connected features row also turns "Not configured" when no
    connection serves the feature, which would cost the connection reads on every page. Read through the app cache,
    then `SettingsService.get_bool` (its request memo; the branding read at the start of the page fetches this key in
    its own query, so a cold page pays nothing more)."""
    from flask import current_app
    cache = current_app.config.get('CACHE')
    if cache:
        try:
            cached = cache.get(_SWITCH_CACHE_KEY)
        except Exception:
            cached = None
        if cached is not None:
            return bool(cached)
    settings = current_app.config.get('SETTINGS_SERVICE')
    on = bool(settings) and settings.get_bool(DEPENDENCY_UPDATES_SWITCH, False)
    if cache:
        try:
            cache.set(_SWITCH_CACHE_KEY, on, timeout=_SWITCH_CACHE_TTL)
        except Exception:
            pass
    return on


def current_state(read_only_role=False, reads_everything=False):
    """`NavState` for the current request and signed-in person. The two role answers come from the context processor
    (app.py), the same values the menu used before."""
    from flask import has_request_context, request
    from flask_login import current_user

    if not has_request_context():
        return NavState(read_only_role=bool(read_only_role), reads_everything=bool(reads_everything))
    from services import demo_mode, licence_service

    role = getattr(current_user, 'role', None)
    return NavState(
        endpoint=request.endpoint or '',
        blueprint=request.blueprint or '',
        view_args=dict(request.view_args or {}),
        role=role,
        read_only_role=bool(read_only_role),
        reads_everything=bool(reads_everything),
        dependency_updates_on=dependency_updates_on(),
        # Only the roles that have a Licence item pay for the question (it is the shared cached read the band uses).
        licence_in_force=licence_service.in_force() if role in STAFF else True,
        page_open=demo_mode.page_is_open if demo_mode.is_shared_account(current_user) else None,
    )
