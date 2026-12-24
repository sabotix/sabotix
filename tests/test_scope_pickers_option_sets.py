"""SELECTOR-STD-01 P0: the option-set harness, driven by `services.scope_options_service.SCOPE_PICKERS`.

A control that chooses a Product, Project or Environment registers there. For every registered picker and every role
that sees it (admin, manager, a po with a Project grant and a Product grant, a user with none) this asserts:

(a) the ids the page renders are exactly `options_for(...)` for the picker's action and kind;
(b) every id the set offers is accepted by the decision the POST asks, and
(c) every real id outside the set is refused by that decision;
(d) an empty set renders the control's empty state (or no option at all), never the whole list.

Part (b) and (c) hold the service to the existing decision id by id, so a rule that changes on one side only fails
here. A picker registered without an adapter below fails `test_every_picker_has_an_adapter`, so a new control cannot
join the registry unchecked. In P0 the registry holds the controls the plan calls reference-good (`reference=True`);
a reference picker that did not match would be reported, not changed. P2 and P3 add the pickers of the admin pages (API
tokens, registry login bindings, prioritization engine assignment): they are `staff_only` below, because the page itself is
closed to everyone else and the set is every Product and Project, so for them points (c) and (d) have nothing to refuse
and nothing empty to show; a POST of an id outside the set is held in `tests/test_prio_engine_assignment_ids.py` and
`tests/test_tok_01_admin_ui.py`.

P10 adds the action pickers of the Issue rules form, the Create Project form, repository discovery, the routing rule
form, the CI integration wizard, the onboarding steps and the New finding form. They are mostly `staff_only` pages (the
set is every row); the wizard, the onboarding CI step and the New finding form have their own rule below.

P7 adds the report pages: the Issues filter (F4), the Environment step of the scan report, comparison and schedule
forms (A15), the "New schedule" Project (A16) and the evidence pack's tree (A17). They are the `report` action (the
owner rule of RPT-01 K1 and the pack rule of AUD-01), held to `utils.auth.require_product_access('owner')` and
`scan_report_access.may_request_evidence_pack` below; `ReportActionTests` holds the class itself and the POST checks.
P5 adds the scanning pickers (the Run scan Environment, the schedules Project, the scan definition Environment), the
Scans list Environment filter and the DAST routing rule's target Project.

The service itself is held to the same four points for every action class, whatever is registered.
"""
import os
import unittest
from html.parser import HTMLParser

from tests import pg_support, sql_counter
from tests.scope_options_world import build

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

FOUR_ROLES = ('admin', 'manager', 'po', 'nobody')
STAFF = ('admin', 'sec_admin')


class _Selects(HTMLParser):
    """The `value`s of the `<option>`s inside `<select name=...>` and of the checked-or-not `<input type=checkbox name=...>`
    boxes, per name, and the `data-status-band` kinds."""

    def __init__(self):
        super().__init__()
        self.options = {}
        self.by_id = {}
        self.boxes = {}
        self.bands = []
        self._select = None
        self._select_id = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'select':
            self._select = attrs.get('name')
            self._select_id = attrs.get('id')
            self.options.setdefault(self._select, [])
            self.by_id.setdefault(self._select_id, [])
        elif tag == 'option' and self._select is not None and attrs.get('value'):
            self.options[self._select].append(attrs['value'])
            self.by_id[self._select_id].append(attrs['value'])
        elif tag == 'input' and attrs.get('type') == 'checkbox' and attrs.get('name') and attrs.get('value'):
            self.boxes.setdefault(attrs['name'], []).append(attrs['value'])
        if 'data-status-band' in attrs:
            self.bands.append(attrs['data-status-band'])

    def handle_endtag(self, tag):
        if tag == 'select':
            self._select = None


def parse(html):
    parser = _Selects()
    parser.feed(html)
    return parser


class Adapter:
    """How the harness reads one registered picker: the roles that see it, the ids it renders per kind, the existing
    decision the POST asks per (kind, id), and the marker of its empty state (None: the control is simply absent).
    `staff_only`: an admin page whose set is every row, so no role is refused and none sees an empty set."""

    def __init__(self, roles, render, rule, empty_marker=None, staff_only=False, subset=False, never_empty=False):
        self.roles, self.render, self.rule, self.empty_marker = roles, render, rule, empty_marker
        self.staff_only = staff_only
        # `subset`: the page lists only what has data (Projects with an inventory, an upload row), so the control
        # may offer fewer ids than the set, never one more. `never_empty`: every role the page serves has a set
        # (the Environment filter of a Project's own page, open to every account), so no role shows an empty state.
        self.subset, self.never_empty = subset, never_empty


class HarnessBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._close)
        from models import db
        from models.native import NativeTeam, NativeTeamMember
        from services.settings_service import SettingsService
        self.db = db
        self.w = build(db)
        settings = SettingsService()
        settings.set('SELF_SERVICE_TOKENS_ENABLED', 'true')
        settings.set('MANUAL_SCAN_ENABLED', 'true')
        settings.set('MANUAL_SCAN_CALLBACK_BASE_URL', 'https://dashboard.example.test')
        from models.native import NativePrioritizationEngine
        engine = NativePrioritizationEngine(
            name='harness-engine', is_default=False, weights={}, risk_thresholds={'urgent': 800, 'needs_action': 500,
                                                                                   'medium': 250})
        db.session.add(engine)
        team = NativeTeam(name='harness-team')
        db.session.add(team)
        db.session.flush()
        # every role under test may read the team's page; an owner of a team sees its two grant forms
        for uid in ('manager', 'po', 'nobody'):
            db.session.add(NativeTeamMember(team_id=team.id, user_id=uid, role='owner'))
        db.session.commit()
        self.team_id = team.id
        self.engine_id = engine.id
        self.client = self.app.test_client()
        self.adapters = {
            'teams-grant-project': Adapter(FOUR_ROLES, self._teams_render('product_id', 'project'),
                                           self._grant_rule, 'team-grant-no-project'),
            'teams-grant-product': Adapter(FOUR_ROLES, self._teams_render('product_type_id', 'product'),
                                           self._grant_rule, 'team-grant-no-product'),
            # the staff see a link to the admin page here, not a picker: the roles are the two that may self-serve
            'my-tokens-project': Adapter(('manager', 'po', 'nobody'), self._tokens_render('project:', 'project'),
                                         self._token_rule),
            'my-tokens-product': Adapter(('manager', 'po', 'nobody'), self._tokens_render('portfolio:', 'product'),
                                         self._token_rule),
            # NOTIF-01: my e-mail setting for a Project. A manager gets no project e-mail, so has no such form.
            'notification-project': Adapter(
                ('admin', 'po', 'nobody'), self._page_render('/profile/', 'project_id', 'project'), self._view_rule),
            # P5: the real page, as the macro draws it (target mode: the Environment select is the only one that names the field)
            'run-scan-environment': Adapter(
                FOUR_ROLES, self._page_render('/scans/run', 'environment_id', 'environment'), self._scan_rule,
                empty_marker='scope-select-empty'),
            'schedules-project': Adapter(
                FOUR_ROLES, self._page_render('/scans/schedules', 'project_id', 'project'), self._schedule_rule,
                empty_marker='scope-select-empty'),
            'scan-definition-environment': Adapter(
                ('admin', 'po', 'maint'),
                self._page_render(lambda: f'/project/{self.w.ids.projects["a1"]}/scan-definitions/new?scanner=Trivy',
                                  'environment_id', 'environment'),
                self._definition_environment_rule, never_empty=True),
            'scans-list-environment': Adapter(
                FOUR_ROLES, self._page_render('/scans', 'environment_id', 'environment'),
                self._jobs_environment_rule, subset=True, never_empty=True, staff_only=True),   # every account reads every Project: none is refused
            # Follow-up 2: the Suggestions tab of `beta`: the Sources card's Project picker (its Projects with an address)
            'dast-repo-project': Adapter(
                ('admin', 'po'),
                self._page_render(lambda: f'/product/{self.w.ids.products["beta"]}/dast-routing?tab=suggestions',
                                  'project_id', 'project'),
                self._dast_target_rule, subset=True, never_empty=True),
            # A18: the page of the Product `beta` (the one the po manages as a whole); the set is that Product's Projects
            'dast-route-target-project': Adapter(
                ('admin', 'po'),
                self._page_render(lambda: f'/product/{self.w.ids.products["beta"]}/dast-routing/rules/new',
                                  'target_project_id', 'project'),
                self._dast_target_rule, never_empty=True),
            'api-tokens-product': Adapter(STAFF, self._checkboxes_render('/config/api-tokens', 'portfolio_ids', 'product'),
                                          self._exists_rule, staff_only=True),
            'api-tokens-project': Adapter(STAFF, self._checkboxes_render('/config/api-tokens', 'project_ids', 'project'),
                                          self._exists_rule, staff_only=True),
            'registry-login-product': Adapter(
                STAFF, self._checkboxes_render('/config/package-registries', 'binding_product', 'product'),
                self._exists_rule, staff_only=True),
            'registry-login-project': Adapter(
                STAFF, self._checkboxes_render('/config/package-registries', 'binding_project', 'project'),
                self._exists_rule, staff_only=True),
            'engine-product': Adapter(STAFF, self._checkboxes_render(self._engine_url, 'products', 'product'),
                                      self._exists_rule, staff_only=True),
            'engine-project': Adapter(STAFF, self._checkboxes_render(self._engine_url, 'projects', 'project'),
                                      self._exists_rule, staff_only=True),
            'workbench-findings-project': Adapter(FOUR_ROLES, self._workbench_render('/findings'),
                                                  self._workbench_rule('all')),
            'workbench-triage-project': Adapter(FOUR_ROLES, self._workbench_render('/triage'),
                                                self._workbench_rule('triage')),
            'workbench-my-queue-project': Adapter(FOUR_ROLES, self._workbench_render('/my-queue'),
                                                  self._workbench_rule('my_queue')),
            'ra-list-project': Adapter(FOUR_ROLES, self._page_render('/risk-acceptances/', 'product_id', 'project'),
                                       self._view_rule),
            'ra-list-product': Adapter(FOUR_ROLES, self._page_render('/risk-acceptances/', 'product_type_id', 'product'),
                                       self._view_rule),
            'fp-list-project': Adapter(FOUR_ROLES, self._page_render('/false-positives/', 'product_id', 'project'),
                                       self._view_rule),
            'fp-list-product': Adapter(FOUR_ROLES, self._page_render('/false-positives/', 'product_type_id', 'product'),
                                       self._view_rule),
            'components-overview-project': Adapter(
                FOUR_ROLES, self._page_render('/components/search', 'product_id', 'project'), self._view_rule,
                subset=True),
            'components-overview-product': Adapter(
                FOUR_ROLES, self._page_render('/components/search', 'product_type_id', 'product'), self._view_rule,
                subset=True),
            'project-components-environment': Adapter(
                FOUR_ROLES, self._page_render(self._project_url('components'), 'environment_id', 'environment'),
                self._read_rule, never_empty=True),
            'upgrade-plan-environment': Adapter(
                FOUR_ROLES, self._page_render(self._project_url('upgrade-plan'), 'environment_id', 'environment'),
                self._read_rule, never_empty=True),
            'licences-environment': Adapter(
                FOUR_ROLES, self._page_render(self._project_url('licences'), 'environment_id', 'environment'),
                self._read_rule, never_empty=True),
            'upload-health-project-environment': Adapter(
                FOUR_ROLES, self._page_render(self._project_url('uploads'), 'environment_id', 'environment'),
                self._read_rule, never_empty=True),
            'upload-health-project': Adapter(
                FOUR_ROLES, self._page_render('/operations/uploads', 'product_id', 'project'), self._view_rule,
                subset=True),
            'relocated-risk-project': Adapter(
                FOUR_ROLES, self._page_render('/advisory/relocated-risk', 'product_id', 'project'), self._view_rule,
                subset=True),
            # Follow-up 1: the metrics bar, read on the Posture page (Flow and Operations draw the same partial). The
            # Environment control is there once a Project is chosen: the harness chooses alpha-api, the Project every
            # `options()` call of an Environment picker is built for. A person with no grant on it gets a 404, so
            # `nobody` is not among the Environment roles.
            'metrics-project': Adapter(
                FOUR_ROLES, self._page_render('/metrics/posture', 'product_id', 'project'), self._view_rule,
                subset=True),
            'metrics-environment': Adapter(
                ('admin', 'manager', 'po'),
                self._page_render(lambda: f'/metrics/posture?product_id={self.w.ids.projects["a1"]}',
                                  'environment_id', 'environment'),
                self._read_rule, never_empty=True),
            # P10: the action pickers. "New product…" and the like are the page's own values, not ids: the readers keep
            # the numeric options only.
            'issue-rule-project': Adapter(STAFF, self._page_render('/issue-rules/new', 'scope_project', 'project'),
                                          self._exists_rule, staff_only=True),
            'issue-rule-product': Adapter(STAFF, self._page_render('/issue-rules/new', 'scope_portfolio', 'product'),
                                          self._exists_rule, staff_only=True),
            'create-project-product': Adapter(
                STAFF, self._page_render('/config/products', 'prod_type_id', 'product', select_id='create_prod_type_id'),
                self._exists_rule, staff_only=True),
            'discovery-product': Adapter(STAFF, self._discovery_render, self._exists_rule, staff_only=True),
            'registry-route-project': Adapter(STAFF, self._registry_route_render, self._exists_rule, staff_only=True),
            'ci-wizard-product': Adapter(
                FOUR_ROLES, self._page_render(
                    '/integration?ci=gitlab&scanner=Trivy+Scan&mode=upload&step=3', 'product_id', 'product'),
                self._wizard_rule, empty_marker='scope-select-empty'),
            'onboarding-product': Adapter(STAFF, self._page_render('/onboarding/product', 'product_id', 'product'),
                                          self._exists_rule, staff_only=True),
            'onboarding-ci-environment': Adapter(
                STAFF, self._page_render(self._project_url('ci', root='/onboarding'), 'environment_id', 'environment'),
                self._project_environment_rule, staff_only=True, subset=True),
            # P7: the report pages. The report forms are the owners' (and staff's) pages: a role the decorator refuses
            # is not listed. The Issues page and the schedule list are open to everyone, so they see an empty set.
            'issues-project': Adapter(FOUR_ROLES, self._page_render('/reports/issues', 'project_id', 'project'),
                                      self._view_rule),
            'issues-product': Adapter(FOUR_ROLES, self._page_render('/reports/issues', 'product_type_id', 'product'),
                                      self._view_rule),
            'scan-report-environment': Adapter(
                ('admin', 'po'), self._page_render(self._project_url('new', root='/reports/scan/project'),
                                                   'environment_id', 'environment'),
                self._report_environment_rule, never_empty=True),
            'scan-delta-environment': Adapter(
                ('admin', 'po'), self._page_render(self._project_url('delta/new', root='/reports/scan/project'),
                                                   'environment_id', 'environment'),
                self._report_environment_rule, never_empty=True),
            'scan-schedule-environment': Adapter(
                ('admin', 'po'), self._page_render(self._project_url('schedules/new', root='/reports/scan/project'),
                                                   'environment_id', 'environment'),
                self._report_environment_rule, never_empty=True),
            'report-schedules-project': Adapter(
                FOUR_ROLES, self._page_render('/reports/scan/schedules', 'project_id', 'project'), self._owner_rule),
            'evidence-pack-product': Adapter(
                ('admin', 'po'), self._checkboxes_render('/reports/scan/evidence-pack/new', 'product_type_id',
                                                         'product'), self._pack_rule, never_empty=True),
            'evidence-pack-project': Adapter(
                ('admin', 'po'), self._checkboxes_render('/reports/scan/evidence-pack/new', 'project_id', 'project'),
                self._pack_rule, never_empty=True),
            'evidence-pack-environment': Adapter(
                ('admin', 'po'), self._checkboxes_render('/reports/scan/evidence-pack/new', 'environment_id',
                                                         'environment'), self._pack_rule, never_empty=True),
            'new-finding-environment': Adapter(
                ('admin', 'po', 'maint'),
                self._page_render(lambda: f'/product/{self.w.ids.projects["a1"]}/finding/new', 'environment_id',
                                  'environment'),
                self._new_finding_rule, never_empty=True),
            # Follow-up 3: Retroactive actions. One checkbox list draws both kinds; the page offers the Projects and
            # Environments that hold a current component list (the render seeds two), a subset of the staff set.
            'retro-project': Adapter(STAFF, self._retro_render('project_ids', 'project'), self._retro_rule,
                                     staff_only=True, subset=True),
            'retro-environment': Adapter(STAFF, self._retro_render('environment_ids', 'environment'),
                                         self._retro_rule, staff_only=True, subset=True),
            # Follow-ups of P11. The scan move of a scan of beta-core to beta-edge (the Product `beta`, the one the po
            # manages as a whole): the rows are the page's own, so the set is held to options_for minus the source.
            'scan-move-project': Adapter(
                ('admin', 'po'), self._scan_move_render('target_project_id', 'project'), self._scan_move_target_rule,
                never_empty=True),
            'scan-move-environment': Adapter(
                ('admin', 'po'), self._scan_move_render('environment_id', 'environment'),
                self._scan_move_environment_rule, never_empty=True),
            # The Edit Project modal: a Product picker for the staff and for a person who owns a Product.
            'edit-project-product': Adapter(
                ('admin', 'po'), self._page_render('/config/products', 'prod_type_id', 'product',
                                                   select_id='edit_prod_type'),
                self._project_move_rule, never_empty=True),
        }

    def _close(self):
        self.db.session.remove()
        self.ctx.pop()

    def user(self, uid):
        from models import User
        return self.db.session.get(User, uid)

    def login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    # -- rendering ---------------------------------------------------------------------------------------------------

    def _teams_render(self, select_name, kind):
        def render(uid):
            self.login(uid)
            response = self.client.get(f'/teams/{self.team_id}')
            self.assertEqual(response.status_code, 200, (uid, response.status_code))
            parsed = parse(response.get_data(as_text=True))
            return {kind: [int(v) for v in parsed.options.get(select_name, [])]}, parsed.bands
        return render

    def _engine_url(self):
        return f'/config/prioritization-engines/{self.engine_id}/edit'

    def _checkboxes_render(self, url, box_name, kind):
        """An admin page whose control is a checkbox list (`ui.scope_select`, scope mode): the ids of its boxes."""
        def render(uid):
            self.login(uid)
            response = self.client.get(url() if callable(url) else url)
            self.assertEqual(response.status_code, 200, (uid, response.status_code))
            parsed = parse(response.get_data(as_text=True))
            return {kind: [int(v) for v in parsed.boxes.get(box_name, [])]}, parsed.bands
        return render

    def _retro_render(self, box_name, kind):
        """Retroactive actions (Inventory Watch): the boxes of the page after two Environments got a component list."""
        def render(uid):
            self._seed_component_lists()
            return self._checkboxes_render('/config/retroactive-actions/', box_name, kind)(uid)
        return render

    def _seed_component_lists(self):
        """A current component list in alpha-api's prod and beta-core's prod (once per test)."""
        if getattr(self, '_lists_seeded', False):
            return
        from datetime import date
        from models.native import NativeScanTool, NativeTest
        from services.scan_component_service import store_scan_components
        tool = NativeScanTool.query.filter_by(name='Dependency Check Scan').first() or \
            NativeScanTool(name='Dependency Check Scan')
        self.db.session.add(tool)
        self.db.session.flush()
        for key in ('ea1', 'eb1'):
            test = NativeTest(environment_id=self.w.ids.environments[key], scan_tool_id=tool.id, title='stream',
                              scan_date=date.today())
            self.db.session.add(test)
            self.db.session.flush()
            store_scan_components(self.db.session, test.id, 1, [('npm', '', 'left-pad', '1.0.0')])
        self.db.session.commit()
        self._lists_seeded = True

    def _retro_rule(self, user, kind, target_id):
        # The preview POST: the page is closed to every role but the staff (`security_config_required`); for them a
        # posted id is good when it is in the set the page offered, which is the staff set narrowed to the lists.
        from models.native import NativeEnvironment, NativeProject
        from utils.roles import STAFF_ROLES
        model = NativeEnvironment if kind == 'environment' else NativeProject
        return user.role in STAFF_ROLES and self.db.session.get(model, target_id) is not None

    def _tokens_render(self, prefix, kind):
        def render(uid):
            from flask import render_template_string
            from flask_login import login_user
            with self.app.test_request_context('/'):
                login_user(self.user(uid))
                html = render_template_string("{% include 'partials/my_tokens.html' %}")
            parsed = parse(html)
            values = [v for v in parsed.options.get('target', []) if v.startswith(prefix)]
            return {kind: [int(v[len(prefix):]) for v in values]}, parsed.bands
        return render

    def _workbench_render(self, path):
        # the Project filter of a workbench tab: the <select name="product_id"> of the page (the Product control in
        # front of it posts no name)
        def render(uid):
            self.login(uid)
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, (path, uid, response.status_code))
            parsed = parse(response.get_data(as_text=True))
            self.assertIn('product_id', parsed.options, (path, uid))
            return {'project': [int(v) for v in parsed.options['product_id']]}, parsed.bands
        return render

    def _project_url(self, tail, root='/project'):
        # a Project's own page (alpha-api, the Project with the most Environments of the world)
        return lambda: f'{root}/{self.w.ids.projects["a1"]}/{tail}'

    def _page_render(self, url, select_name, kind, select_id=None):
        """A page whose control is a native `<select name=...>` of `ui.scope_select` (the Project, the Product in front of
        it, or the Environment): the ids of its options, the page's own values ("new") left out. `select_id` names the
        one select of a page that has several of the same name. A page the role may not open fails the test."""
        def render(uid):
            self.login(uid)
            response = self.client.get(url() if callable(url) else url)
            self.assertEqual(response.status_code, 200, (url, uid, response.status_code))
            parsed = parse(response.get_data(as_text=True))
            values = parsed.by_id.get(select_id, []) if select_id else parsed.options.get(select_name, [])
            if select_id:
                self.assertIn(select_id, parsed.by_id, (url, uid, 'the control is not on the page'))
            return {kind: [int(v) for v in values if v.isdigit()]}, parsed.bands
        return render

    def _registry_route_render(self, uid):
        # The routing rule form is drawn only while a registry profile exists, and a profile's own form carries the
        # login-binding lists the P2 pickers read by name: the profile lives for this one render only.
        from models.native import NativePackageRegistry
        profile = NativePackageRegistry(name='harness-npm', ecosystem='npm', protocol='npm_registry',
                                        base_url='https://registry.example.test')
        self.db.session.add(profile)
        self.db.session.commit()
        try:
            return self._page_render('/config/package-registries', 'project_id', 'project',
                                     select_id='routeProjectNew')(uid)
        finally:
            self.db.session.delete(self.db.session.get(NativePackageRegistry, profile.id))
            self.db.session.commit()

    def _discovery_render(self, uid):
        # The review page needs a repository host; the control is the partial every row includes, given what the route
        # gives it (`options_for(user, 'manage', kind='product')`).
        from types import SimpleNamespace
        from flask import render_template
        from flask_login import login_user
        from services.scope_options_service import options_for
        with self.app.test_request_context('/'):
            login_user(self.user(uid))
            html = render_template('config/partials/discovery_product_select.html', gid='7',
                                   row=SimpleNamespace(portfolio_choice=''), new_portfolio='new',
                                   product_options=options_for(self.user(uid), 'manage', kind='product'))
        parsed = parse(html)
        self.assertIn('data-portfolio-select', html)
        return {'product': [int(v) for v in parsed.options.get('portfolio_7', []) if v.isdigit()]}, parsed.bands

    # -- the decisions the POSTs ask -------------------------------------------------------------------------------

    def _grant_rule(self, user, kind, target_id):
        from services.access_service import may_grant_team_access
        if kind == 'project':
            return may_grant_team_access(user, 'viewer', project_id=target_id)
        return may_grant_team_access(user, 'viewer', product_id=target_id)

    def _token_rule(self, user, kind, target_id):
        from services.self_service_token_service import SelfServiceRefusal, check_target
        try:
            check_target(user, **({'project_id': target_id} if kind == 'project' else {'portfolio_id': target_id}))
        except SelfServiceRefusal:
            return False
        return True

    def _exists_rule(self, user, kind, target_id):
        # The POSTs of the admin pages (token create, registry profile save, engine edit): the page is closed to every
        # role but the staff, and for them a posted id is good when the row exists (`_scope_target_ids`,
        # `stage_registry_bindings`).
        from models.native import NativeProduct, NativeProject
        from utils.roles import STAFF_ROLES
        model = NativeProduct if kind == 'product' else NativeProject
        return user.role in STAFF_ROLES and self.db.session.get(model, target_id) is not None
    def _workbench_rule(self, tab):
        # what narrows the tab's query (None: no restriction). Triage and My queue: workbench_filters intersects with
        # _workbench_scope_product_ids. Findings has no tab scope; read_finding_filters turns a Project the person holds
        # no grant on into "list nothing" (admin, sec_admin and manager read every Project)
        def rule(user, kind, project_id):
            if tab == 'all':
                from services.access_service import granted_project_scope
                scope = granted_project_scope(user)
            else:
                from routes.dashboard import _workbench_scope_product_ids
                scope = _workbench_scope_product_ids(tab, user)
            return scope is None or project_id in scope
        return rule

    def _view_rule(self, user, kind, target_id):
        # The grant family the list pages narrow by (granted_project_scope): a Project is readable when it is in it, a
        # Product when it holds a readable Project (the Product control only narrows the Project list)
        from models.native import NativeProject
        from services.access_service import granted_project_scope
        scope = granted_project_scope(user)
        if kind == 'project':
            return scope is None or target_id in scope
        held = [pid for (pid,) in self.db.session.query(NativeProject.id)
                .filter(NativeProject.prod_type_id == target_id).all()]
        return any(scope is None or pid in scope for pid in held)

    def _read_rule(self, user, kind, environment_id):
        # A Project's own page (require_product_access('viewer'), the baseline every account holds) lists that
        # Project's Environments; _environment_in_project keeps any other id out of the query
        from models.native import NativeEnvironment
        from services.access_service import get_project_access_level
        environment = self.db.session.get(NativeEnvironment, environment_id)
        project_id = self.w.ids.projects['a1']
        return environment.product_id == project_id and get_project_access_level(user, project_id) is not None

    def _wizard_rule(self, user, kind, product_id):
        # The CI integration wizard: a Product is usable when the person has a real grant on one of its Projects (admin and
        # sec_admin: any Product), `integration_service._visible_product`, which build() and the token POST end in
        from services.integration_service import _visible_product
        return _visible_product(self.db.session, user, product_id) is not None

    def _project_environment_rule(self, user, kind, environment_id):
        # The onboarding CI step (staff only): an Environment of the Project in the URL; the POST narrows further to the
        # ones with a repository address (the page lists those only, hence `subset`)
        from models.native import NativeEnvironment
        from utils.roles import STAFF_ROLES
        environment = self.db.session.get(NativeEnvironment, environment_id)
        return user.role in STAFF_ROLES and environment.product_id == self.w.ids.projects['a1']

    def _new_finding_rule(self, user, kind, environment_id):
        # New finding: require_product_access('developer') on the Project in the URL, and an Environment of that Project
        from models.native import NativeEnvironment
        from services.access_service import ACCESS_LEVELS, get_project_access_level
        environment = self.db.session.get(NativeEnvironment, environment_id)
        project_id = self.w.ids.projects['a1']
        held = get_project_access_level(user, project_id)
        return (environment.product_id == project_id and held in ACCESS_LEVELS
                and ACCESS_LEVELS.index(held) >= ACCESS_LEVELS.index('developer'))

    def _owner_rule(self, user, kind, project_id):
        # `require_product_access('owner', resource='product_via_project_kwarg')` on a Project: the decorator's
        # short cut for admin and sec_admin, else the access level on the Project must be owner
        from services.access_service import get_project_access_level
        from utils.auth import _level_meets
        from utils.roles import STAFF_ROLES
        return user.role in STAFF_ROLES or _level_meets(get_project_access_level(user, project_id), 'owner')

    def _report_environment_rule(self, user, kind, environment_id):
        # The report forms' POST: `_project_environment_or_404` (an Environment of the Project in the address) after
        # the decorator's owner rule on that Project
        from models.native import NativeEnvironment
        environment = self.db.session.get(NativeEnvironment, environment_id)
        project_id = self.w.ids.projects['a1']
        return environment.product_id == project_id and self._owner_rule(user, 'project', project_id)

    def _pack_rule(self, user, kind, target_id):
        # The evidence pack (K3 a): `may_request_evidence_pack` over the Projects the choice resolves to. A Product is
        # a whole target, so it means every Project it holds now; a Product with none is nobody's
        from models.native import NativeEnvironment
        from services.scan_report_access import may_request_evidence_pack, portfolio_project_ids
        if kind == 'product':
            return may_request_evidence_pack(user, portfolio_project_ids(target_id))
        if kind == 'environment':
            target_id = self.db.session.get(NativeEnvironment, target_id).product_id
        return may_request_evidence_pack(user, [target_id])

    def _scan_rule(self, user, kind, environment_id):
        # run_scan_form / run_scan: the level on the Environment's Project, a read-only role refused, the Project not
        # excluded (ActionCapabilityService.can_project_run_scan, with the manual-scan settings on); the Environment
        # active and addressed (what the Run scan list leaves out)
        from models.native import NativeEnvironment
        from services.action_capability_service import ActionCapabilityService
        from services import manual_scan_service as ms
        environment = self.db.session.get(NativeEnvironment, environment_id)
        if environment.status != 'active' or not environment.source_code_management_uri:
            return False
        return bool(ActionCapabilityService.can_project_run_scan(
            self.db.session, user, ms.environment_project_id(environment)))

    def _schedule_rule(self, user, kind, project_id):
        # The schedules POST before P5 asked only the level; the Projects of the world all hold an active Environment with
        # a repository address, so the independent decision is the level (maintainer and up on the Project, a read-only
        # role refused): the same Projects the list offers
        from services.access_service import ACCESS_LEVELS, get_project_access_level
        from utils.roles import is_read_only
        held = get_project_access_level(user, project_id)
        return (not is_read_only(user) and held in ACCESS_LEVELS
                and ACCESS_LEVELS.index(held) >= ACCESS_LEVELS.index('maintainer'))

    def _definition_environment_rule(self, user, kind, environment_id):
        # sds._validate_environment (the Environment is the Project's) behind a form only a maintainer of the Project opens
        from models.native import NativeEnvironment
        from services.access_service import ACCESS_LEVELS, get_project_access_level
        environment = self.db.session.get(NativeEnvironment, environment_id)
        project_id = self.w.ids.projects['a1']
        held = get_project_access_level(user, project_id)
        return (environment.product_id == project_id and held in ACCESS_LEVELS
                and ACCESS_LEVELS.index(held) >= ACCESS_LEVELS.index('maintainer'))

    def _jobs_environment_rule(self, user, kind, environment_id):
        # The Scans list reads jobs through `_visible_access_map` (every Project a signed-in account holds at least the
        # baseline viewer on); the filter offers the Environments of those jobs, so an Environment of a readable Project
        from models.native import NativeEnvironment
        from services.access_service import get_project_access_level
        environment = self.db.session.get(NativeEnvironment, environment_id)
        return environment.product_id is not None and get_project_access_level(user, environment.product_id) is not None

    def _dast_target_rule(self, user, kind, project_id):
        # `_managed_product` (can_product_manage_dast_routes) and `validate_route` (the target is a Project of the Product)
        from models.native import NativeProject
        from services.action_capability_service import ActionCapabilityService
        product_id = self.w.ids.products['beta']
        project = self.db.session.get(NativeProject, project_id)
        return bool(project.prod_type_id == product_id
                    and ActionCapabilityService.can_product_manage_dast_routes(self.db.session, user, product_id).allowed)

    def _scan_move_render(self, select_name, kind):
        # The move page of one scan of beta-core, with beta-edge chosen (so the Environment picker is drawn). The scan
        # (a test row with no findings) lives for this one render only.
        from datetime import date
        from models.native import NativeTest

        def render(uid):
            source, target = self.w.ids.projects['b1'], self.w.ids.projects['b2']
            test = NativeTest(environment_id=self.w.ids.environments['eb1'], title='harness scan', scan_date=date.today())
            self.db.session.add(test)
            self.db.session.commit()
            test_id = test.id
            try:
                return self._page_render(
                    lambda: f'/project/{source}/scans/{test_id}/move?target_project_id={target}', select_name, kind)(uid)
            finally:
                self.db.session.delete(self.db.session.get(NativeTest, test_id))
                self.db.session.commit()
        return render

    def _scan_move_target_rule(self, user, kind, project_id):
        # `scan_move_submit`: the same-Product rule of the service, and the right on both Projects (`_may_manage_project`)
        from models.native import NativeProject
        from services import dast_route_move_service as moves
        from services.action_capability_service import ActionCapabilityService
        source = self.db.session.get(NativeProject, self.w.ids.projects['b1'])
        target = self.db.session.get(NativeProject, project_id)
        try:
            moves.check_scan_move_target(source, target)
        except moves.DastRouteError:
            return False
        return all(bool(ActionCapabilityService.can_project_edit_settings(self.db.session, user, pid))
                   for pid in (source.id, target.id))

    def _scan_move_environment_rule(self, user, kind, environment_id):
        # an Environment of the chosen target (beta-edge), behind the right on both Projects
        from models.native import NativeEnvironment
        from services.action_capability_service import ActionCapabilityService
        environment = self.db.session.get(NativeEnvironment, environment_id)
        return (environment.product_id == self.w.ids.projects['b2']
                and all(bool(ActionCapabilityService.can_project_edit_settings(self.db.session, user, pid))
                        for pid in (self.w.ids.projects['b1'], self.w.ids.projects['b2'])))

    def _project_move_rule(self, user, kind, product_id):
        # `_project_move_refusal` for beta-core (in `beta`): the id is one the person may move it into when the check
        # lets it through. The Product it already is in is not a move.
        from routes.config import _project_move_refusal
        with self.app.test_request_context('/'):
            return _project_move_refusal(user, self.w.ids.projects['b1'], self.w.ids.products['beta'], product_id) is None

    def every_id(self, kind):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        model = {'product': NativeProduct, 'project': NativeProject, 'environment': NativeEnvironment}[kind]
        return sorted(row[0] for row in self.db.session.query(model.id).all())

    def options(self, picker, uid):
        from services.scope_options_service import options_for
        kwargs = {'kind': picker.kind, **dict(picker.params)}
        if picker.kind == 'environment' and picker.action != 'scan':
            kwargs.setdefault('project_id', self.w.ids.projects['a1'])      # the Project the page belongs to
        if picker.key in ('dast-route-target-project', 'dast-repo-project'):
            kwargs['product_id'] = self.w.ids.products['beta']              # the Product the rule belongs to
        if picker.key == 'scan-move-environment':
            kwargs['project_id'] = self.w.ids.projects['b2']                # the Project the scan moves to
        if picker.key == 'scan-move-project':
            # the page lists the Product's other Projects: the set of the Product, without the Project the scan is in
            from services.scope_options_service import options_from_rows
            offered = options_for(self.user(uid), picker.action, product_id=self.w.ids.products['beta'], **kwargs)
            return options_from_rows('manage', 'project', projects=[
                (row.id, row.name, row.product_id, row.product_name) for row in offered.projects
                if row.id != self.w.ids.projects['b1']])
        return options_for(self.user(uid), picker.action, **kwargs)


class RegisteredPickerTests(HarnessBase):

    def test_every_picker_has_an_adapter_and_a_known_shape(self):
        from services.scope_options_service import ACTIONS, KINDS, SCOPE_PICKERS
        keys = [picker.key for picker in SCOPE_PICKERS]
        self.assertEqual(len(keys), len(set(keys)), 'a key is registered twice')
        for picker in SCOPE_PICKERS:
            self.assertIn(picker.key, self.adapters, f'{picker.key} is registered without an adapter in this file')
            self.assertIn(picker.action, ACTIONS, picker.key)
            self.assertIn(picker.kind, KINDS, picker.key)
            self.assertTrue(picker.field and picker.page and picker.endpoint, picker.key)
        self.assertEqual(set(self.adapters) - set(keys), set(), 'an adapter without a registered picker')

    def test_registered_pages_exist(self):
        from services.scope_options_service import SCOPE_PICKERS
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for picker in SCOPE_PICKERS:
            self.assertTrue(os.path.isfile(os.path.join(root, picker.page)), picker.page)
            self.assertIn(picker.endpoint, self.app.view_functions, picker.endpoint)

    def test_a_rendered_page_offers_exactly_options_for(self):
        from services.scope_options_service import SCOPE_PICKERS
        for picker in SCOPE_PICKERS:
            adapter = self.adapters[picker.key]
            for uid in adapter.roles:
                with self.subTest(picker=picker.key, role=uid):
                    rendered, _bands = adapter.render(uid)
                    options = self.options(picker, uid)
                    if adapter.subset:
                        self.assertLessEqual(set(rendered[picker.kind]), set(options.ids(picker.kind)),
                                             'the page offers an id the set does not hold')
                    else:
                        self.assertEqual(sorted(rendered[picker.kind]), sorted(options.ids(picker.kind)))
                    self.assertEqual(len(rendered[picker.kind]), len(set(rendered[picker.kind])), 'an id twice')

    def test_an_offered_id_is_accepted_and_an_outside_id_refused_by_the_posts_own_decision(self):
        from services.scope_options_service import SCOPE_PICKERS
        for picker in SCOPE_PICKERS:
            adapter = self.adapters[picker.key]
            offered_somewhere = refused_somewhere = False
            for uid in adapter.roles:
                user, options = self.user(uid), self.options(picker, uid)
                for target_id in self.every_id(picker.kind):
                    with self.subTest(picker=picker.key, role=uid, id=target_id):
                        wanted = options.accepts(picker.kind, target_id)
                        self.assertEqual(adapter.rule(user, picker.kind, target_id), wanted,
                                         'the set and the decision behind the POST disagree')
                        offered_somewhere |= wanted
                        refused_somewhere |= not wanted
            self.assertTrue(offered_somewhere, f'{picker.key}: no role was offered anything, the test proves nothing')
            if not adapter.staff_only:
                self.assertTrue(refused_somewhere, f'{picker.key}: no role was refused anything, the test proves nothing')

    def test_an_empty_set_shows_the_empty_state_not_the_whole_list(self):
        from services.scope_options_service import SCOPE_PICKERS
        seen_empty = {}
        for picker in SCOPE_PICKERS:
            adapter = self.adapters[picker.key]
            for uid in adapter.roles:
                options = self.options(picker, uid)
                if not options.empty:
                    continue
                with self.subTest(picker=picker.key, role=uid):
                    seen_empty[picker.key] = True
                    rendered, bands = adapter.render(uid)
                    self.assertEqual(rendered[picker.kind], [], 'an empty set rendered options')
                    if adapter.empty_marker:
                        self.assertIn(adapter.empty_marker, bands)
        for picker in SCOPE_PICKERS:
            adapter = self.adapters[picker.key]
            if not adapter.staff_only and not adapter.never_empty:
                self.assertTrue(seen_empty.get(picker.key), f'{picker.key}: no role had an empty set')


class ServiceDirectTests(HarnessBase):
    """The four points, against the service alone, for every action class and kind (nothing needs registering)."""

    MATRIX = (('view', 'project'), ('view', 'product'), ('manage', 'project'), ('manage', 'product'),
              ('grant', 'project'), ('grant', 'product'), ('token', 'project'), ('token', 'product'),
              ('scan', 'environment'), ('scan', 'project'), ('assigned', 'project'), ('assigned', 'product'),
              ('read', 'project'), ('read', 'product'), ('read', 'environment'), ('upload', 'project'),
              ('upload', 'product'), ('schedule', 'project'), ('report', 'project'), ('report', 'product'),
              ('report', 'environment'))

    def test_every_class_accepts_what_it_offers_and_refuses_the_rest(self):
        from werkzeug.exceptions import Forbidden, NotFound
        from services.scope_options_service import options_for, require_offered
        for action, kind in self.MATRIX:
            for uid in self.w.users:
                with self.subTest(action=action, kind=kind, role=uid):
                    options = options_for(self.user(uid), action, kind=kind)
                    offered = set(options.ids(kind))
                    for target_id in self.every_id(kind):
                        if target_id in offered:
                            self.assertEqual(require_offered(options, kind, str(target_id)), target_id)
                        else:
                            with self.assertRaises(Forbidden):
                                require_offered(options, kind, target_id)
                    with self.assertRaises(NotFound):
                        require_offered(options, kind, 987654)
                    self.assertEqual(options.empty, not offered)
                    self.assertEqual(options.total, len(offered))
                    if options.empty:
                        self.assertFalse(options.unrestricted, 'an empty set must never read as no restriction')

    def test_the_workbench_tabs_offer_the_projects_their_query_scope_lists(self):
        from routes.dashboard import _workbench_scope_product_ids, workbench_project_options
        from services.access_service import granted_project_scope
        every = frozenset(self.every_id('project'))
        for tab in ('all', 'triage', 'my_queue'):
            for uid in self.w.users:
                with self.subTest(tab=tab, role=uid):
                    user = self.user(uid)
                    # Findings has no tab scope: read_finding_filters keeps a Project only when it is granted
                    scope = granted_project_scope(user) if tab == 'all' else _workbench_scope_product_ids(tab, user)
                    expected = every if scope is None else frozenset(scope)
                    self.assertEqual(workbench_project_options(tab, user).ids('project'), expected)

    def test_read_offers_every_project_and_its_environments_to_every_account_but_a_deactivated_one(self):
        """The Environment filter of a Project's own page (P9): the baseline viewer every account holds."""
        from werkzeug.exceptions import Forbidden
        from services.scope_options_service import options_for, require_offered
        every_project = frozenset(self.every_id('project'))
        a1 = self.w.ids.projects['a1']
        a1_environments = frozenset(self.w.ids.environments[key] for key in ('ea1', 'eold', 'enouri'))
        other = self.w.ids.environments['ea2']
        for uid in self.w.users:
            with self.subTest(role=uid):
                user = self.user(uid)
                projects = options_for(user, 'read', kind='project')
                environments = options_for(user, 'read', kind='environment', project_id=a1)
                if uid == 'gone':
                    self.assertTrue(projects.empty and environments.empty)
                    continue
                self.assertEqual(projects.ids('project'), every_project)
                self.assertEqual(environments.ids('environment'), a1_environments)
                self.assertTrue(environments.accepts('environment', self.w.ids.environments['ea1']))
                with self.assertRaises(Forbidden):
                    require_offered(environments, 'environment', other)

    def test_a_set_wrapped_from_rows_a_page_read_is_ordered_and_flat_without_a_product(self):
        from services.scope_options_service import options_from_rows
        options = options_from_rows('view', 'project', projects=[(7, 'zeta'), (3, 'Alpha'), (7, 'zeta')])
        self.assertEqual([(row.id, row.name, row.product_id) for row in options.projects],
                         [(3, 'Alpha', None), (7, 'zeta', None)])
        self.assertEqual(options.products, ())
        self.assertEqual((options.total, options.empty), (2, False))
        grouped = options_from_rows('view', 'project', projects=[(1, 'b', 20, 'Two'), (2, 'a', 10, 'One'),
                                                                   (3, 'c', 10, 'One')])
        self.assertEqual([(row.id, row.name) for row in grouped.products], [(10, 'One'), (20, 'Two')])
        self.assertEqual([row.id for row in grouped.projects], [2, 3, 1])
        envs = options_from_rows('read', 'environment', environments=[(9, 'stage'), (4, 'Prod')], project_id=5)
        self.assertEqual([(row.id, row.name, row.project_id) for row in envs.environments],
                         [(4, 'Prod', 5), (9, 'stage', 5)])
        self.assertTrue(options_from_rows('view', 'project').empty)
        with self.assertRaises(ValueError):
            options_from_rows('nonsense', 'project')

    def test_an_empty_set_is_none_for_every_class_and_role_without_a_grant(self):
        from services.scope_options_service import ACTIONS, options_for
        for action in ACTIONS:
            # `read` is the baseline every signed-in account holds on every Project: only a deactivated one has none
            for uid in (('gone',) if action == 'read' else ('nobody', 'gone')):
                options = options_for(self.user(uid), action, kind='environment' if action == 'scan' else 'project')
                self.assertTrue(options.empty, (action, uid))
                self.assertEqual(
                    (options.ids('product'), options.ids('project'), options.ids('environment')),
                    (frozenset(), frozenset(), frozenset()))


class PostCheckTests(HarnessBase):
    """P10: each action picker's POST asks the set the page offered, before anything is written: a malformed or unknown
    id is a 404, a real id outside the set a 403 (A4, A6, A8, A10, A11, A19; A7's import needs a repository host and is
    held in tests/test_ux_1_discovery.py's neighbours)."""

    def count(self, model):
        self.db.session.expire_all()
        return self.db.session.query(model).count()

    def post(self, uid, url, **data):
        self.login(uid)
        return self.client.post(url, data=data)

    def test_new_finding_asks_the_projects_environments(self):
        from models.native import NativeFinding
        before = self.count(NativeFinding)
        url = f'/product/{self.w.ids.projects["a1"]}/finding/new'
        other_project = str(self.w.ids.environments['ea2'])
        self.assertEqual(self.post('po', url, environment_id=other_project, title='t', severity='High',
                                   description='d').status_code, 403)
        for posted in ('abc', '987654', '-1', '\u00b2'):
            self.assertEqual(self.post('po', url, environment_id=posted, title='t', severity='High',
                                       description='d').status_code, 404, posted)
        offered = self.post('po', url, environment_id=str(self.w.ids.environments['ea1']))   # fields missing: a flash
        self.assertNotIn(offered.status_code, (403, 404))
        self.assertEqual(self.count(NativeFinding), before)

    def test_the_wizard_token_asks_the_products_it_offered(self):
        from models.dashboard import ApiToken as NativeApiToken
        before = self.count(NativeApiToken)
        form = dict(ci='gitlab', scanner='Trivy Scan', mode='upload', project='x', environment='y', token_name='t')
        for posted in ('abc', '987654', '0'):
            self.assertEqual(self.post('admin', '/integration/token', product_id=posted, **form).status_code, 404,
                             posted)
        # a Product the person holds no grant on is outside their set
        self.assertEqual(self.post('po', '/integration/token', product_id=str(self.w.ids.products['gamma']),
                                   **form).status_code, 403)
        self.assertEqual(self.count(NativeApiToken), before)

    def test_the_issue_rule_scope_asks_the_form_s_set(self):
        from models.native import NativeIssueRule
        before = self.count(NativeIssueRule)
        for scope_type, field in (('project', 'scope_project'), ('portfolio', 'scope_portfolio')):
            for posted in ('abc', '987654'):
                response = self.post('admin', '/issue-rules/new', rule_name='r', scope_type=scope_type,
                                     **{field: posted})
                self.assertEqual(response.status_code, 404, (scope_type, posted))
        offered = self.post('admin', '/issue-rules/new', rule_name='r', scope_type='project',
                            scope_project=str(self.w.ids.projects['a1']))
        self.assertNotIn(offered.status_code, (403, 404))
        empty = self.post('admin', '/issue-rules/new', rule_name='r', scope_type='project', scope_project='')
        self.assertNotIn(empty.status_code, (403, 404))             # the engine's own message at the field
        self.assertEqual(self.count(NativeIssueRule), before + (1 if offered.status_code in (301, 302) else 0))

    def test_create_project_asks_the_products_it_offered(self):
        from models.native import NativeProject
        before = self.count(NativeProject)
        for posted in ('abc', '987654', '-3'):
            self.assertEqual(self.post('admin', '/config/products', action='create', name='made-by-test',
                                       prod_type_id=posted).status_code, 404, posted)
        self.assertEqual(self.count(NativeProject), before)
        for posted in ('', 'new', str(self.w.ids.products['gamma'])):          # the page's own values and an offered id
            self.assertNotIn(self.post('admin', '/config/products', action='create', name='',
                                       prod_type_id=posted).status_code, (403, 404), posted)

    def test_the_routing_rule_asks_the_projects_it_offered(self):
        from models.native import NativePackageRegistry, NativePackageRegistryRoute
        profile = NativePackageRegistry(name='post-npm', ecosystem='npm', protocol='npm_registry',
                                        base_url='https://registry.example.test')
        self.db.session.add(profile)
        self.db.session.commit()
        before = self.count(NativePackageRegistryRoute)
        form = dict(name='r', registry_id=str(profile.id), match_type='default', fallback_policy='authoritative')
        for posted in ('abc', '987654'):
            self.assertEqual(self.post('admin', '/config/package-registry-routes/save', project_id=posted,
                                       **form).status_code, 404, posted)
        self.assertEqual(self.count(NativePackageRegistryRoute), before)
        for posted in ('', str(self.w.ids.projects['a1'])):                      # "Global" and an offered Project
            self.assertEqual(self.post('admin', '/config/package-registry-routes/save', project_id=posted,
                                       **form).status_code, 302, posted)
        self.assertEqual(self.count(NativePackageRegistryRoute), before + 2)

    def test_onboarding_asks_the_products_and_environments_it_offered(self):
        from models.native import NativeProduct
        before = self.count(NativeProduct)
        for posted in ('abc', '987654'):
            self.assertEqual(self.post('admin', '/onboarding/product', product_id=posted).status_code, 404, posted)
        self.assertEqual(self.count(NativeProduct), before)
        ci = f'/onboarding/{self.w.ids.projects["a1"]}/ci'
        self.assertEqual(self.post('admin', ci, environment_id=str(self.w.ids.environments['ea2'])).status_code, 403)
        self.assertEqual(self.post('admin', ci, environment_id='987654').status_code, 404)
        self.assertEqual(self.post('admin', ci, environment_id='abc').status_code, 404)
        self.assertNotIn(self.post('admin', ci, environment_id=str(self.w.ids.environments['ea1'])).status_code,
                         (403, 404))


class ReportActionTests(HarnessBase):
    """P7: `options_for(user, 'report')`, the owner rule of the report pages, and the report POSTs that ask it."""

    def opts(self, uid, **kwargs):
        from services.scope_options_service import options_for
        return options_for(self.user(uid), 'report', **kwargs)

    def count(self, model):
        self.db.session.expire_all()
        return self.db.session.query(model).count()

    def test_report_offers_the_projects_the_person_owns_and_a_product_only_when_every_project_is_owned(self):
        ids = self.w.ids
        every = frozenset(ids.projects.values())
        for uid in ('admin', 'sec_admin'):
            offered = self.opts(uid)
            self.assertEqual(offered.ids('project'), every)
            self.assertEqual(offered.ids('product'), frozenset({ids.products['alpha'], ids.products['beta']}),
                             'a Product with no Project (gamma) holds nothing to report on')
            self.assertTrue(offered.unrestricted)
            self.assertEqual(offered.partial_products, ())
        po = self.opts('po')
        self.assertEqual(po.ids('project'), frozenset({ids.projects['a1'], ids.projects['b1'], ids.projects['b2']}))
        # alpha is listed (a1 is the person's) but not as a whole: a2 is not
        self.assertEqual(po.partial_products, (ids.products['alpha'],))
        self.assertEqual(po.ids('product'), frozenset({ids.products['beta']}))
        self.assertFalse(po.accepts('product', ids.products['alpha']))
        self.assertTrue(po.accepts('product', ids.products['beta']))
        self.assertFalse(po.unrestricted)
        for uid in ('maint', 'dev', 'viewer', 'manager', 'nobody', 'gone'):
            offered = self.opts(uid)
            self.assertTrue(offered.empty and not offered.unrestricted, uid)

    def test_owning_the_last_project_makes_the_product_whole(self):
        from models.native import NativeProjectMember
        ids = self.w.ids
        self.db.session.add(NativeProjectMember(product_id=ids.projects['a2'], user_id='po', access_level='owner'))
        self.db.session.commit()
        po = self.opts('po')
        self.assertEqual(po.partial_products, ())
        self.assertEqual(po.ids('product'), frozenset({ids.products['alpha'], ids.products['beta']}))

    def test_the_partial_product_is_a_heading_and_never_a_target(self):
        from services.scope_options_service import options_for, scope_groups
        ids = self.w.ids
        po = self.opts('po')
        groups = {g.product_id: g for g in scope_groups(po)}
        self.assertFalse(groups[ids.products['alpha']].offered)
        self.assertEqual([p.id for p in groups[ids.products['alpha']].projects], [ids.projects['a1']])
        self.assertTrue(groups[ids.products['beta']].offered)
        self.assertEqual(options_for(self.user('po'), 'report', kind='product').total, 1)
        self.assertEqual(options_for(self.user('po'), 'report', kind='project').total, 3)

    def test_environments_of_one_project_and_of_every_offered_project(self):
        ids = self.w.ids
        a1, a2 = ids.projects['a1'], ids.projects['a2']
        mine = frozenset({ids.environments['ea1'], ids.environments['eold'], ids.environments['enouri']})
        self.assertEqual(self.opts('po', kind='environment', project_id=a1).ids('environment'), mine)
        self.assertEqual(self.opts('admin', kind='environment', project_id=a1).ids('environment'), mine)
        self.assertTrue(self.opts('po', kind='environment', project_id=a2).empty, 'a Project the person does not own')
        self.assertEqual(self.opts('admin', kind='environment', project_id=a2).ids('environment'),
                         frozenset({ids.environments['ea2']}))
        for uid in ('maint', 'manager', 'nobody'):
            self.assertTrue(self.opts(uid, kind='environment', project_id=a1).empty, uid)
        pack = self.opts('po', kind='project', with_environments=True)
        self.assertEqual(pack.ids('environment'), mine | {ids.environments['eb1'], ids.environments['eb2']})
        self.assertEqual(self.opts('admin', kind='environment').ids('environment'), frozenset(ids.environments.values()))
        from services.scope_options_service import options_for, scope_environments
        self.assertEqual(set(scope_environments(pack)), {a1, ids.projects['b1'], ids.projects['b2']})
        with self.assertRaises(ValueError):
            options_for(self.user('admin'), 'view', with_environments=True)

    def test_the_scope_picker_draws_the_environments_under_their_project_when_asked(self):
        # `environment_name` adds the set's Environments under each Project (the evidence pack); a Product in the set's
        # `partial_products` is a heading with no box
        import re
        from flask import render_template_string
        from models.native import NativeEnvironment
        ids = self.w.ids
        template = ("{% import 'partials/components.html' as ui %}{{ ui.scope_select(options, mode='scope', kind='action'"
                    ", product_name='product_type_id', project_name='project_id', environment_name='environment_id',"
                    " selected_environments=[chosen]) }}")
        options = self.opts('po', kind='project', with_environments=True)
        html = render_template_string(template, options=options, chosen=ids.environments['ea1'])
        boxes = lambda name: {int(v) for v in re.findall(r'type="checkbox" name="%s" value="(\d+)"' % name, html)}
        self.assertEqual(boxes('environment_id'), set(options.ids('environment')))
        self.assertEqual(boxes('project_id'), set(options.ids('project')))
        self.assertEqual(boxes('product_type_id'), {ids.products['beta']})
        self.assertRegex(html, r'value="%d"\s+data-scope-environment[^>]*\schecked' % ids.environments['ea1'])
        self.assertIn('data-scope-environment data-project="%d" data-name="alpha-api \u203a prod"' % ids.projects['a1'],
                      html)
        self.assertIn('You may act on only some of its projects.', html)
        # a Project with no Environment says so
        self.db.session.query(NativeEnvironment).filter_by(product_id=ids.projects['b2']).delete()
        self.db.session.commit()
        again = render_template_string(template, options=self.opts('po', kind='project', with_environments=True),
                                       chosen=0)
        self.assertIn('No environment yet.', again)

    def test_the_statements_stay_bounded(self):
        # Ceilings, as for the other classes: the staff read the rows (one statement) and the environments (one more);
        # anyone else adds the grant map. Nothing grows with the number of Projects.
        ceilings = {(): (1, 2), ('environment',): (1, 2), ('pack',): (2, 3)}

        def count(uid, **kwargs):
            user = self.user(uid)
            self.db.session.expire_all()
            _ = user.role, user.id
            from services.scope_options_service import options_for
            with sql_counter.statements(self.db.engine) as seen:
                options_for(user, 'report', **kwargs)
            return len(seen)
        a1 = self.w.ids.projects['a1']
        for key, kwargs in (((), {}), (('environment',), {'kind': 'environment', 'project_id': a1}),
                            (('pack',), {'kind': 'project', 'with_environments': True})):
            staff_max, member_max = ceilings[key]
            for uid in ('admin', 'sec_admin'):
                self.assertLessEqual(count(uid, **kwargs), staff_max, (key, uid))
            for uid in ('po', 'maint', 'manager', 'nobody'):
                self.assertLessEqual(count(uid, **kwargs), member_max, (key, uid))

    # -- the POSTs ------------------------------------------------------------------------------------------------

    def post(self, uid, url, **data):
        from services import rate_limiter
        rate_limiter.limiter.reset()                # the request limit is not what these tests are about
        self.login(uid)
        return self.client.post(url, data=data)

    def _narrowed(self):
        # a set that offers no Environment: what an owner who lost the Project between the form and the POST would get
        from services.scope_options_service import ScopeOptions
        return ScopeOptions(action='report', kind='environment')

    def test_the_environment_posts_ask_the_set_before_anything_is_written(self):
        from unittest.mock import patch
        from models.native import NativeScanReport, NativeScanReportSchedule
        a1 = self.w.ids.projects['a1']
        env = str(self.w.ids.environments['ea1'])
        foreign = str(self.w.ids.environments['ea2'])
        reports, schedules = self.count(NativeScanReport), self.count(NativeScanReportSchedule)
        tails = ('new', 'delta/new', 'schedules/new')
        for tail in tails:
            url = f'/reports/scan/project/{a1}/{tail}'
            # an Environment of another Project is a 404 as ever; a real one the set does not offer is a 403
            self.assertEqual(self.post('po', url, environment_id=foreign).status_code, 404, tail)
            with patch('routes.reports._report_environment_options', return_value=self._narrowed()):
                self.assertEqual(self.post('po', url, environment_id=env).status_code, 403, tail)
                self.assertEqual(self.post('admin', url, environment_id=env).status_code, 403, tail)
        self.assertEqual(self.count(NativeScanReport), reports)
        self.assertEqual(self.count(NativeScanReportSchedule), schedules)
        for tail in tails:
            # offered: whatever the form says next, it is not this check that refuses
            self.assertNotIn(self.post('po', f'/reports/scan/project/{a1}/{tail}', environment_id=env).status_code,
                             (403, 404), tail)

    def _pack(self, uid, **data):
        data.setdefault('period_from', '2026-03-01')
        data.setdefault('period_to', '2026-05-31')
        data.setdefault('language', 'en')
        return self.post(uid, '/reports/scan/evidence-pack/new', **data)

    def test_the_pack_post_asks_the_set_for_every_ticked_id(self):
        from models.native import NativeScanReport
        ids = self.w.ids
        before = self.count(NativeScanReport)
        sentence = 'You may request an evidence pack only for projects you own.'
        # a Project, an Environment and a Product the person does not own, and a Product they own in part: 403, the
        # form kept, nothing queued
        for data in ({'project_id': [str(ids.projects['a2'])]},
                     {'project_id': [str(ids.projects['a1']), str(ids.projects['a2'])]},
                     {'environment_id': [str(ids.environments['ea2'])]},
                     {'product_type_id': [str(ids.products['alpha'])]},
                     {'product_type_id': [str(ids.products['gamma'])]}):
            response = self._pack('po', **data)
            self.assertEqual(response.status_code, 403, data)
            self.assertIn(sentence, response.get_data(as_text=True))
        # an id that names no row: 400, with its own sentence
        for data in ({'project_id': ['987654']}, {'environment_id': ['987654']}, {'product_type_id': ['987654']}):
            for uid in ('po', 'admin'):
                response = self._pack(uid, **data)
                self.assertEqual(response.status_code, 400, (uid, data))
                self.assertIn('names a product, project or environment that does not exist',
                              response.get_data(as_text=True))
        self.assertEqual(self.count(NativeScanReport), before)
        # offered: not refused by the set (a pack of an owned Project, and of a Product owned whole)
        for data in ({'project_id': [str(ids.projects['a1'])]}, {'product_type_id': [str(ids.products['beta'])]},
                     {'environment_id': [str(ids.environments['eb1'])]}):
            self.assertNotIn(self._pack('po', **data).status_code, (403,), data)


class ScanningPickerTests(HarnessBase):
    """P5: the scanning pickers (A12, A13, A14), the Scans list filter (F9) and the DAST rule's target Project (A18)."""

    def project_without_environment(self, name, grant_to=('maint',)):
        from models.native import NativeProject, NativeProjectMember
        project = NativeProject(name=name, prod_type_id=self.w.ids.products['alpha'])
        self.db.session.add(project)
        self.db.session.flush()
        for uid in grant_to:
            self.db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level='maintainer'))
        self.db.session.commit()
        return project.id

    def zap_definition(self, project_id, **extra):
        from models.manual_scan import ScanDefinition
        row = ScanDefinition(project_id=project_id, name=extra.pop('name', 'zap-target'), scanner='ZAP', **extra)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def schedule_ids(self, uid):
        from services.scope_options_service import options_for
        return set(options_for(self.user(uid), 'schedule', kind='project').ids('project'))

    def test_a_schedule_is_offered_the_repository_projects_at_maintainer_and_the_live_zap_projects(self):
        ids = self.w.ids.projects
        orphan = self.project_without_environment('orphan')                 # maintainer, nothing to schedule
        zap_only = self.project_without_environment('zap-only')
        self.zap_definition(zap_only)
        self.assertEqual(self.schedule_ids('maint'), {ids['a1'], zap_only}, 'a repository Project and a ZAP one')
        self.assertNotIn(orphan, self.schedule_ids('maint'))
        self.assertNotIn(orphan, self.schedule_ids('admin'))
        self.assertEqual(self.schedule_ids('admin'), set(ids.values()) | {zap_only})
        self.assertEqual(self.schedule_ids('dev'), set(), 'a developer starts a scan, a schedule stays maintainer and up')
        for uid in ('manager', 'nobody', 'viewer', 'gone'):
            self.assertEqual(self.schedule_ids(uid), set(), uid)

    def test_a_turned_off_or_deleted_zap_definition_offers_no_project(self):
        from datetime import datetime
        from models.manual_scan import ScanDefinition
        off = self.project_without_environment('zap-off')
        gone = self.project_without_environment('zap-gone')
        self.zap_definition(off, enabled=False)
        self.zap_definition(gone, deleted_at=datetime(2026, 1, 1))
        self.assertFalse({off, gone} & self.schedule_ids('maint'))
        self.assertEqual(self.db.session.query(ScanDefinition).count(), 2)

    def test_the_schedules_post_asks_the_set_the_form_offered_before_it_writes(self):
        from models.manual_scan import ScanDefinition, ScanSchedule
        orphan = self.project_without_environment('orphan')
        zap_only = self.project_without_environment('zap-only')
        self.zap_definition(zap_only)
        written = lambda: (self.count(ScanSchedule), self.count(ScanDefinition))
        form = dict(definition_mode='new', cadence='daily', local_time='02:00', scanners='Trivy',
                    new_definition_name='from-post')
        before = written()
        # plan finding 2: a maintainer Project with nothing to schedule was accepted; now it is outside the set (403),
        # as is a Project the person only develops in
        self.assertEqual(self.post('maint', '/scans/schedules', project_id=str(orphan), **form).status_code, 403)
        self.assertEqual(self.post('dev', '/scans/schedules', project_id=str(self.w.ids.projects['a2']),
                                   **form).status_code, 403)
        self.assertEqual(self.post('maint', '/scans/schedules', project_id=str(self.w.ids.projects['b1']),
                                   **form).status_code, 403)
        self.assertEqual(self.post('maint', '/scans/schedules', project_id='987654', **form).status_code, 404)
        self.assertEqual(written(), before)
        # an offered Project is not refused for that reason (the Trivy definition may still fail its own checks)
        for project_id in (self.w.ids.projects['a1'], zap_only):
            self.assertNotIn(self.post('maint', '/scans/schedules', project_id=str(project_id), **form).status_code,
                             (403, 404), project_id)

    def test_the_run_page_draws_the_scan_options_as_one_target_cascade(self):
        self.login('maint')
        response = self.client.get('/scans/run')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        ids = self.w.ids.environments
        self.assertIn('data-mode="target"', html)
        self.assertEqual(html.count('name="environment_id"'), 1, 'only the Environment select names the field')
        self.assertIn(f'<option value="{ids["ea1"]}" data-project="{self.w.ids.projects["a1"]}"', html)
        for hidden in ('ea2', 'eb1', 'eold', 'enouri'):
            self.assertNotIn(f'<option value="{ids[hidden]}" data-project=', html, hidden)
        self.assertNotIn('id="productSelect"', html)
        self.login('nobody')
        empty = self.client.get('/scans/run').get_data(as_text=True)
        self.assertIn('scope-select-empty', empty)
        self.assertIn('No environment you can scan has an SCM connection configured', empty)

    def test_the_scans_list_filter_names_the_project_and_offers_only_the_environments_of_the_jobs(self):
        from models.manual_scan import ManualScanJob
        ids = self.w.ids
        for key, project in (('ea1', 'a1'), ('eb1', 'b1')):
            self.db.session.add(ManualScanJob(environment_id=ids.environments[key], project_id=ids.projects[project],
                                              status='succeeded', requested_by_id='admin', ref='main',
                                              commit_sha='a' * 40))
        self.db.session.commit()
        self.login('admin')
        html = self.client.get('/scans').get_data(as_text=True)
        self.assertIn('>alpha-api \u00b7 prod</option>', html)
        self.assertIn('>beta-core \u00b7 prod</option>', html)
        for quiet in ('ea2', 'eb2', 'eold'):
            self.assertNotIn(f'<option value="{ids.environments[quiet]}"', html, quiet)
        chosen = self.client.get('/scans', query_string={'environment_id': ids.environments['eb1']})
        self.assertRegex(chosen.get_data(as_text=True), rf'<option value="{ids.environments["eb1"]}"[^>]*selected')

    def test_the_dast_rule_target_is_a_project_of_the_rules_product(self):
        from models.native import NativeDastRoute
        beta = self.w.ids.products['beta']
        url = f'/product/{beta}/dast-routing/rules'
        form = dict(host='app.example.test', path_prefix='/api', enabled='on')
        before = self.count(NativeDastRoute)
        # another Product's Project (403) and an id that names none (404), before the rule service is asked
        self.assertEqual(self.post('admin', url, target_project_id=str(self.w.ids.projects['a1']), **form).status_code, 403)
        self.assertEqual(self.post('po', url, target_project_id=str(self.w.ids.projects['a1']), **form).status_code, 403)
        self.assertEqual(self.post('admin', url, target_project_id='987654', **form).status_code, 404)
        self.assertEqual(self.post('admin', url, target_project_id='abc', **form).status_code, 400)   # not a number: no choice
        self.assertEqual(self.count(NativeDastRoute), before)
        # a Project of the Product the person manages: accepted
        self.assertEqual(self.post('po', url, target_project_id=str(self.w.ids.projects['b1']), **form).status_code, 302)
        self.assertEqual(self.count(NativeDastRoute), before + 1)
        # no choice at all is the form's own refusal, not a 403
        self.assertEqual(self.post('po', url, **form).status_code, 400)

    def count(self, model):
        self.db.session.expire_all()
        return self.db.session.query(model).count()

    def post(self, uid, url, **data):
        self.login(uid)
        return self.client.post(url, data=data)


class UploadActionTests(HarnessBase):
    """`options_for(user, 'upload')`: the CI integration wizard's offer."""

    def test_staff_offer_every_product_and_anyone_else_the_products_of_their_real_grants(self):
        from services.scope_options_service import options_for
        ids = self.w.ids
        every = frozenset(ids.products.values())
        for uid in ('admin', 'sec_admin'):
            offered = options_for(self.user(uid), 'upload', kind='product')
            self.assertEqual(offered.ids('product'), every, 'an empty Product (gamma) is offered to staff too')
            self.assertTrue(offered.unrestricted)
        self.assertEqual(options_for(self.user('po'), 'upload', kind='product').ids('product'),
                         frozenset({ids.products['alpha'], ids.products['beta']}))
        self.assertEqual(options_for(self.user('dev'), 'upload', kind='product').ids('product'),
                         frozenset({ids.products['alpha']}))
        for uid in ('manager', 'nobody', 'gone'):
            offered = options_for(self.user(uid), 'upload', kind='product')
            self.assertTrue(offered.empty and not offered.unrestricted, uid)


class DependencyUpdatesFilterTests(HarnessBase):
    """F10 (P9): the Dependency updates picker is a GET form with a server-side filter, so it works without
    JavaScript. Its choices are repository slugs, not Projects of ours, so it is not a `ui.scope_select` and not in
    SCOPE_PICKERS; the rule it holds is the same: a slug that is not one of the reader's repositories lists nothing."""

    def setUp(self):
        super().setUp()
        from routes.renovate import RENOVATE_CACHE_KEY
        from services.settings_service import SettingsService
        SettingsService().set('RENOVATE_REFRESH_ENABLED', '1')
        cache = self.app.config['CACHE']
        self.assertIsNotNone(cache, 'the test app has no cache')

        def update(iid, path):
            return {'id': iid, 'iid': iid, 'title': f'chore(deps): bump {iid}', 'project_name': path.split('/')[-1],
                    'project_path': path, 'web_url': f'https://code.example.test/{path}/-/merge_requests/{iid}',
                    'labels': ['dependencies'], 'age_days': 3, 'created_at': '2026-10-20T10:00:00.000Z',
                    'provider': 'gitlab', 'bot': 'renovate', 'host': 'code.example.test'}
        cache.set(RENOVATE_CACHE_KEY, {'mrs': [update(1, 'grp/alpha'), update(2, 'grp/alpha'), update(3, 'grp/beta')],
                                       'last_update': '2026-10-25 10:00', 'projects': ['grp/alpha', 'grp/beta']})
        self.addCleanup(cache.delete, RENOVATE_CACHE_KEY)

    def rows(self, query=''):
        self.login('admin')
        response = self.client.get('/renovate' + query)
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        import re
        tags = re.findall(r'<tr class="mr-row"[^>]*>', body)
        shown = [re.search(r'data-project="([^"]+)"', tag).group(1) for tag in tags if ' hidden' not in tag]
        return body, shown, len(tags)

    def test_the_picker_is_a_get_form_that_posts_project(self):
        body, shown, total = self.rows()
        self.assertRegex(body, r'<form method="GET" action="/renovate"[^>]*id="projectFilterForm"')
        self.assertRegex(body, r'<select id="projectFilter" name="project"')
        self.assertIn('data-dependency-apply', body)
        self.assertEqual((total, sorted(shown)), (3, ['grp-alpha', 'grp-alpha', 'grp-beta']))

    def test_a_chosen_project_lists_only_its_rows_without_javascript(self):
        body, shown, total = self.rows('?project=grp-alpha')
        self.assertEqual((total, shown), (3, ['grp-alpha', 'grp-alpha']))      # the others stay in the page, hidden
        self.assertIn('<option value="grp-alpha" selected>', body)
        self.assertIn('id="mrCount">2<', body)
        self.assertIn('title="Clear Filters"', body)

    def test_a_slug_that_names_no_repository_of_the_reader_lists_nothing(self):
        body, shown, total = self.rows('?project=someone-elses-repo')
        self.assertEqual((total, shown), (3, []))
        self.assertIn('id="mrCount">0<', body)
        body, shown, _total = self.rows('?project=')
        self.assertEqual(len(shown), 3)


if __name__ == '__main__':
    unittest.main()
