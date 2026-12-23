"""PROFILE-02 part 2: the Profile page's layout and its Overview tab (`/profile/`).

PostgreSQL (`pg_support`), the real app, audit rows written by `build_audit_entry` the way the application writes
them. What is pinned:

* the tab bar (Overview, Scorecard, Preferences, API tokens, Security) and where each old anchor lands: `#account` in Overview,
  `#language`, `#report-emails` and `#hints` in Preferences, `#api-tokens` in its own tab (only for who may have
  tokens), `#security` in Security; `/preferences/` still redirects; `initProfileTabs` exists and the templates carry
  no inline script and no raw hex colour;
* the identity card (name, e-mail, role, member since from the first `login` row else "Unknown", last sign-in, team
  chips, Product and Project counts, the link to the Scorecard tab);
* each Overview block with data and with nothing: open work (numbers and the list each one links to), contribution
  tiles (a zero drawn muted), the calendar as a real table (caption, a text in every cell), the feed (a sentence per
  action, a link only for a target the person may open, plain words for "no access" and "deleted", never `detail`),
  the Account lists;
* the Scorecard tab (PROFILE-02 follow-up, 0.9.4): grade, totals, the 12-week trend bridge and the Projects table of
  the person alone, and the empty case;
* a second person's rows, names and findings never appear on the page.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TODAY = date.today()
PEOPLE = (('pg-dev', 'user'), ('pg-other', 'user'), ('pg-admin', 'admin'), ('pg-new', 'user'), ('pg-req', 'user'))


def now_naive():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def seed_world(db):
    """People, two Projects (`pg-p1` for the developer, `pg-p2` for the other person), findings and one pending
    risk acceptance. Returns a namespace with what the tests look up."""
    from models import User
    from models.native import (NativeAppUser, NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                               NativeProjectMember, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                               NativeTeam, NativeTeamMember, NativeTest, SLAInstanceConfig)
    s = db.session
    world = SimpleNamespace(users={}, projects={}, tests={}, findings={}, ras={})
    for uid, role in PEOPLE:
        user = User(uid, f'Person {uid}', f'{uid}@example.invalid')
        user.role = role
        user.locale = 'en'
        user.whats_new_dismissed_version = '99.0.0'
        s.add(user)
        world.users[uid] = user
        s.add(NativeAppUser(username=uid, email=f'{uid}@example.invalid'))
    portfolio = NativeProduct(name='pg-portfolio')
    s.add(portfolio)
    s.flush()
    for name in ('p1', 'p2'):
        project = NativeProject(name=f'pg-{name}', prod_type_id=portfolio.id)
        s.add(project)
        s.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id)
        s.add(env)
        s.flush()
        test = NativeTest(environment_id=env.id, title='t', scan_date=TODAY)
        s.add(test)
        s.flush()
        world.projects[name], world.tests[name] = project, test
    s.add(NativeProjectMember(product_id=world.projects['p1'].id, user_id='pg-dev', access_level='developer'))
    s.add(NativeProjectMember(product_id=world.projects['p2'].id, user_id='pg-other', access_level='owner'))
    team = NativeTeam(name='pg-team')
    s.add(team)
    s.flush()
    s.add(NativeTeamMember(team_id=team.id, user_id='pg-dev', role='owner'))
    s.query(SLAInstanceConfig).delete()
    for severity in ('Critical', 'High', 'Medium', 'Low'):
        s.add(SLAInstanceConfig(severity=severity, days=7, enabled=False))

    def finding(project, title, severity, **state):
        row = dict(active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        row.update(state)
        f = NativeFinding(test_id=world.tests[project].id, title=title, severity=severity,
                          date=TODAY - timedelta(days=5), **row)
        s.add(f)
        s.flush()
        world.findings[title] = f
        return f

    finding('p1', 'Visible p1 finding', 'Critical')
    finding('p1', 'p1 critical two', 'Critical')
    finding('p1', 'p1 high', 'High')
    finding('p1', 'p1 medium', 'Medium')
    finding('p1', 'p1 low', 'Low')
    finding('p1', 'p1 closed', 'High', active=False)
    finding('p2', 'SECRET-P2-FINDING', 'Critical')
    # A pending risk acceptance by somebody else on a p1 finding (an administrator may decide it) and one on p2 only.
    requester = s.query(NativeAppUser).filter_by(username='pg-req').one()
    for name, title in (('Visible RA', 'Visible p1 finding'), ('SECRET-P2-RA', 'SECRET-P2-FINDING')):
        ra = NativeRiskAcceptance(name=name, status='pending', created_by_id=requester.id, created_at=now_naive())
        s.add(ra)
        s.flush()
        s.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=world.findings[title].id))
        world.ras[name] = ra
    s.commit()
    return world


def log_row(db, user, action, when=None, target_type=None, target_id=None, detail='free text'):
    """One audit row by a human actor, at `when` (naive UTC; default now)."""
    from utils.audit import build_audit_entry, human_actor
    entry = build_audit_entry(action, target_type=target_type, target_id=target_id, detail=detail,
                              actor=human_actor(user))
    entry.timestamp = when or now_naive()
    db.session.add(entry)
    db.session.commit()
    return entry


class ProfilePage02TestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('DEFAULT_LOCALE', 'en')
        self.settings.set('SELF_SERVICE_TOKENS_ENABLED', 'true')
        self.world = seed_world(db)
        self.dev = self.world.users['pg-dev']

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _page(self, uid='pg-dev'):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        response = client.get('/profile/')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def _panels(html):
        """{panel slug: its html}: the panels are siblings, each runs to the next one (the last, to the end)."""
        parts = re.split(r'<section role="tabpanel" id="profile-panel-([a-z-]+)"', html)
        return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}

    @staticmethod
    def _kpi(html, label):
        match = re.search(r'font-size: 10px;">\s*' + re.escape(label) + r'\s*</div>\s*<div[^>]*>\s*(\d+)\s*</div>',
                          html)
        return int(match.group(1)) if match else None

    def _overview(self, uid='pg-dev'):
        return self._panels(self._page(uid))['overview']

    # -- tabs and anchors --------------------------------------------------------------------------------------

    def test_five_tabs_each_with_its_panel(self):
        html = self._page()
        tabs = re.findall(r'role="tab" id="tab-([a-z-]+)"[^>]*aria-controls="(profile-panel-[a-z-]+)"', html)
        self.assertEqual([t[0] for t in tabs], ['overview', 'scorecard', 'preferences', 'api-tokens', 'security'])
        panels = self._panels(html)
        self.assertEqual(['profile-panel-' + slug for slug in panels], [t[1] for t in tabs])
        # The first is shown, the others are hidden until initProfileTabs shows one.
        self.assertRegex(html, r'id="profile-panel-overview"[^>]*data-profile-panel="overview">')
        for slug in ('scorecard', 'preferences', 'api-tokens', 'security'):
            self.assertRegex(html, r'id="profile-panel-%s"[^>]*hidden>' % slug)
        for label in ('Overview', 'Scorecard', 'Preferences', 'API tokens', 'Security'):
            self.assertRegex(html, r'<span>\s*%s\s*</span>' % label)

    def test_every_old_anchor_lands_in_its_panel(self):
        panels = self._panels(self._page())
        where = {'account': 'overview', 'language': 'preferences', 'report-emails': 'preferences',
                 'hints': 'preferences', 'api-tokens': 'api-tokens', 'security': 'security'}
        for anchor, slug in where.items():
            with self.subTest(anchor=anchor):
                for other, text in panels.items():
                    present = ('id="%s"' % anchor) in text
                    self.assertEqual(present, other == slug, (anchor, other))

    def test_no_api_tokens_tab_for_who_may_not_have_tokens(self):
        self.settings.set('SELF_SERVICE_TOKENS_ENABLED', 'false')
        html = self._page('pg-dev')
        self.assertNotIn('tab-api-tokens', html)
        self.assertNotIn('profile-panel-api-tokens', html)
        self.assertEqual(list(self._panels(html)), ['overview', 'scorecard', 'preferences', 'security'])

    def test_preferences_redirect_still_works(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'pg-dev'
            sess['_fresh'] = True
        response = client.get('/preferences/')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/'))

    def test_the_tab_script_exists_and_the_templates_stay_clean(self):
        with open(os.path.join(ROOT, 'static', 'js', 'secops.js'), encoding='utf-8') as handle:
            script = handle.read()
        self.assertIn('function initProfileTabs(', script)
        self.assertIn('data-profile-tabs', script)
        self.assertIn('function initScorecardTrend(', script)
        for name in ('profile.html', 'profile_person.html', 'partials/profile_identity.html',
                     'partials/profile_overview.html', 'partials/profile_scorecard.html', 'partials/profile_when.html'):
            with open(os.path.join(ROOT, 'templates', *name.split('/')), encoding='utf-8') as handle:
                source = handle.read()
            with self.subTest(template=name):
                # No inline script: only the two library files in `head` and the JSON data bridge (not executed).
                for tag in re.findall(r'<script[^>]*>', source):
                    self.assertTrue('src="{{ asset_url(' in tag or 'type="application/json"' in tag, tag)
                self.assertNotRegex(source, r'\son[a-z]+="')
                self.assertNotRegex(source, r'#[0-9a-fA-F]{3,8}\b')
                self.assertNotRegex(source, r'style="[^"]*#')

    # -- scorecard ---------------------------------------------------------------------------------------------

    @staticmethod
    def _stat(html, name):
        match = re.search(r'data-scorecard-%s>\s*([0-9.]+)' % name, html)
        return match.group(1) if match else None

    def test_the_scorecard_tab_draws_the_persons_own_numbers(self):
        panel = self._panels(self._page())['scorecard']
        # pg-dev holds `pg-p1` at developer level: two Critical, one High, five open in all.
        self.assertEqual(self._stat(panel, 'projects'), '1')
        self.assertEqual(self._stat(panel, 'critical'), '2')
        self.assertEqual(self._stat(panel, 'high'), '1')
        self.assertEqual(self._stat(panel, 'active'), '5')
        self.assertEqual(self._stat(panel, 'breaches'), '0')
        self.assertEqual(self._stat(panel, 'compliance'), '100.0')
        self.assertIn('data-scorecard-grade', panel)
        self.assertIn('Security scorecard', panel)
        # No snapshot yet, so no trend card (as the old page drew none).
        self.assertNotIn('scorecardTrendChart', panel)
        table = panel.split('data-scorecard-projects-table', 1)[1]
        self.assertIn('href="/project/%s"' % self.world.projects['p1'].id, table)
        self.assertIn('pg-p1', table)
        # Another person's Project, its numbers and its findings are not on the page.
        self.assertNotIn('pg-p2', panel)
        self.assertNotIn('SECRET-P2-FINDING', panel)

    def _snapshots(self):
        """Two sync snapshots, a week apart: p1's numbers (what the trend shows) and p2's (it must not)."""
        from models.dashboard import ProductSnapshot, SyncSnapshot
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        for days, p1, p2 in ((14, (4, 2, 9), 90), (7, (2, 1, 5), 91)):
            snap = SyncSnapshot(timestamp=now - timedelta(days=days))
            self.db.session.add(snap)
            self.db.session.flush()
            for name, (critical, high, active) in (('p1', p1), ('p2', (p2, p2, p2))):
                self.db.session.add(ProductSnapshot(snapshot_id=snap.id, product_id=self.world.projects[name].id,
                                                    name=name, critical=critical, high=high, active=active,
                                                    sla_breaches=0))
        self.db.session.commit()

    def test_the_scorecard_trend_is_a_json_bridge_for_the_script(self):
        import json
        self._snapshots()
        html = self._page()
        panel = self._panels(html)['scorecard']
        self.assertIn('id="scorecardTrendChart"', panel)
        self.assertIn('Vulnerability Trend (12 Weeks)', panel)
        raw = re.search(r'<script type="application/json" id="scorecardTrendData">(.*?)</script>', panel, re.S).group(1)
        data = json.loads(raw)
        self.assertEqual(data['labels'], {'critical': 'Critical', 'high': 'High', 'active': 'Active'})
        # The person's own Project alone, oldest day first.
        self.assertEqual(len(data['series']['labels']), 2)
        self.assertEqual(data['series']['critical'], [4, 2])
        self.assertEqual(data['series']['high'], [2, 1])
        self.assertEqual(data['series']['active'], [9, 5])
        # The two library files are loaded by the page; the chart itself is drawn from static/js/secops.js.
        self.assertIn('chart.umd.min.js', html)
        self.assertIn('js/charts.js', html)

    def test_the_scorecard_of_a_person_with_no_project_is_empty_not_missing(self):
        panel = self._panels(self._page('pg-new'))['scorecard']
        self.assertEqual(self._stat(panel, 'projects'), '0')
        self.assertEqual(self._stat(panel, 'active'), '0')
        self.assertEqual(self._stat(panel, 'compliance'), '0.0')
        self.assertIn('data-scorecard-empty', panel)
        self.assertIn('No projects assigned to you.', panel)

    # -- identity card -----------------------------------------------------------------------------------------

    def test_identity_card(self):
        log_row(self.db, self.dev, 'login', when=datetime(2026, 3, 14, 6, 0))
        log_row(self.db, self.dev, 'login', when=datetime(2026, 9, 1, 6, 0))
        self.dev.last_login = now_naive() - timedelta(days=3)
        self.db.session.commit()
        html = self._page()
        card = html.split('data-profile-identity', 1)[1].split('</aside>', 1)[0]
        self.assertIn('Person pg-dev', card)
        self.assertIn('pg-dev@example.invalid', card)
        self.assertRegex(card, r'data-profile-role>\s*User\s*<')
        self.assertRegex(card, r'data-profile-member-since>\s*Mar 14, 2026\s*<')
        self.assertRegex(card, r'data-profile-last-sign-in>\s*\w{3} \d{1,2}, \d{4}')
        self.assertIn('pg-team', card)
        self.assertRegex(card, r'data-profile-product-count><span[^>]*>0</span>')
        self.assertRegex(card, r'data-profile-project-count><span[^>]*>1</span>')
        self.assertRegex(card, r'href="#scorecard"[^>]*data-profile-scorecard-link')
        self.assertIn('>PE<', card)    # the initials, as the sidebar draws them

    def test_member_since_is_unknown_without_a_login_row(self):
        card = self._page().split('data-profile-identity', 1)[1].split('</aside>', 1)[0]
        self.assertRegex(card, r'data-profile-member-since>\s*Unknown\s*<')
        self.assertRegex(card, r'data-profile-last-sign-in>\s*-\s*<')

    # -- open work ---------------------------------------------------------------------------------------------

    def test_open_work_numbers_and_the_lists_behind_them(self):
        html = self._overview()
        self.assertEqual(self._kpi(html, 'Open findings'), 5)
        self.assertEqual(self._kpi(html, 'Critical'), 2)
        self.assertEqual(self._kpi(html, 'High'), 1)
        self.assertEqual(self._kpi(html, 'SLA breached'), 0)
        self.assertEqual(self._kpi(html, 'Pending approvals'), 0)
        block = html.split('data-profile-open-work', 1)[1].split('data-profile-contributions', 1)[0]
        hrefs = re.findall(r'class="kpi-link stretched-link"', block)
        self.assertEqual(len(re.findall(r'href="(/my-queue[^"]*|/risk-acceptances/[^"]*)" class="kpi-link', block)), 5)
        self.assertRegex(block, r'href="/my-queue\?[^"]*severity=Critical[^"]*" class="kpi-link')
        self.assertRegex(block, r'href="/my-queue\?[^"]*preset=sla_breached[^"]*" class="kpi-link')
        self.assertRegex(block, r'href="/risk-acceptances/\?status=pending" class="kpi-link')
        self.assertEqual(len(hrefs), 5)
        self.assertIn('aria-label="View your Critical findings"', block)
        self.assertIn('Across 1 assigned Project', block)
        self.assertRegex(block, r'/review-queue\?mine=1">0</a>')
        # The severity mix: 2 Critical, 1 High, 1 Medium, 1 Low.
        self.assertIn('Critical 2 · High 1 · Medium 1 · Low 1', block)
        self.assertNotIn('SECRET-P2', html)

    def test_pending_approvals_count_for_an_administrator_without_a_project(self):
        html = self._overview('pg-admin')
        block = html.split('data-profile-open-work', 1)[1].split('data-profile-contributions', 1)[0]
        self.assertIn('data-profile-open-work-empty', block)
        self.assertIn('No Project is assigned to you', block)
        self.assertRegex(block, r'href="/risk-acceptances/\?status=pending">\s*2 risk acceptances wait for your decision')

    def test_open_work_empty_state_for_a_new_person(self):
        html = self._overview('pg-new')
        self.assertIn('data-profile-open-work-empty', html)
        self.assertIn('No Project is assigned to you', html)
        self.assertNotIn('kpi-strip', html)

    # -- contributions -----------------------------------------------------------------------------------------

    def test_contribution_tiles_show_both_windows_and_mute_zeros(self):
        for i in range(3):
            log_row(self.db, self.dev, 'note_add', when=now_naive() - timedelta(days=1 + i))
        log_row(self.db, self.dev, 'note_add', when=now_naive() - timedelta(days=60))
        log_row(self.db, self.dev, 'risk_acceptance_approved')
        log_row(self.db, self.dev, 'risk_acceptance_rejected', when=now_naive() - timedelta(days=45))
        html = self._overview()
        tiles = {m.group(1): m.group(2) for m in re.finditer(
            r'data-contribution="([a-z_]+)">(.*?)(?=data-contribution=|</section>|<div class="card" data-profile-calendar)',
            html, re.S)}
        self.assertEqual(list(tiles), ['triage', 'false_positive', 'ra_requested', 'ra_approved', 'notes', 'issues',
                                       'scans'])
        notes = tiles['notes']
        self.assertRegex(notes, r'profile-contrib-30 m">\s*<span class="visually-hidden">Last 30 days: </span>3</span>')
        self.assertRegex(notes, r'<b>4</b> in 90 days')
        self.assertNotIn('is-zero', notes)
        self.assertRegex(tiles['ra_approved'], r'profile-contrib-30 m">.*?>1</span>')
        self.assertIn('rejected: 0 in 30 days, 1 in 90', tiles['ra_approved'])
        for key in ('triage', 'false_positive', 'ra_requested', 'issues', 'scans'):
            with self.subTest(key=key):
                self.assertEqual(tiles[key].count('is-zero'), 2)

    # -- calendar ----------------------------------------------------------------------------------------------

    def test_calendar_is_a_real_table_with_a_caption_and_a_text_in_every_cell(self):
        log_row(self.db, self.dev, 'note_add')
        log_row(self.db, self.dev, 'note_add')
        log_row(self.db, self.dev, 'status_change', when=now_naive() - timedelta(days=40))
        log_row(self.db, self.dev, 'login')    # a sign-in is not an action
        html = self._overview()
        table = html.split('<table class="activity-calendar">', 1)[1].split('</table>', 1)[0]
        caption = re.search(r'<caption[^>]*>(.*?)</caption>', table, re.S).group(1)
        self.assertIn('3 actions in the last 12 months.', ' '.join(caption.split()))
        self.assertRegex(' '.join(caption.split()), r'Busiest day: \w+ \d{1,2}, \d{4}, 2 actions\.')
        body = table.split('<tbody>', 1)[1]
        self.assertEqual(body.count('<tr>'), 7)
        self.assertEqual(body.count('scope="row"'), 7)
        cells = re.findall(r'<td class="(lvl-\d[^"]*|is-future)"[^>]*>(.*?)</td>', body, re.S)
        self.assertEqual(len(cells), 53 * 7)
        drawn = [(cls, text) for cls, text in cells if cls != 'is-future']
        self.assertTrue(drawn)
        for cls, text in drawn:
            self.assertRegex(text, r'<span class="visually-hidden">\w+ \d{1,2}, \d{4}: (\d+ actions?|no actions)</span>')
        self.assertEqual(sum(1 for cls, _ in drawn if ' today' in cls), 1)
        today_cell = [text for cls, text in drawn if ' today' in cls][0]
        self.assertIn(': 2 actions', today_cell)
        self.assertEqual(sum(1 for _c, text in drawn if ': 1 action<' in text), 1)
        self.assertIn('scope="col"', table.split('<tbody>', 1)[0])

    def test_calendar_for_a_new_person_says_so(self):
        html = self._overview('pg-new')
        caption = ' '.join(re.search(r'<caption[^>]*>(.*?)</caption>', html, re.S).group(1).split())
        self.assertEqual(caption, 'No actions yet. Your first triage decision shows up here.')
        cells = re.findall(r'<td class="(lvl-\d[^"]*)"', html)
        self.assertTrue(cells)
        self.assertTrue(all(c.startswith('lvl-0') for c in cells))
        self.assertIn('region" tabindex="0" aria-label="Activity calendar, scrolls sideways"', html)

    # -- the feed ----------------------------------------------------------------------------------------------

    def _seed_feed(self):
        w = self.world
        visible = w.findings['Visible p1 finding']
        secret = w.findings['SECRET-P2-FINDING']
        when = now_naive()
        rows = [
            ('mark_false_positive', 'finding', visible.id),
            ('status_change', 'finding', secret.id),
            ('note_add', 'finding', 987654),
            ('risk_acceptance_requested', 'risk_acceptance', w.ras['Visible RA'].id),
            ('risk_acceptance_approved', 'risk_acceptance', w.ras['SECRET-P2-RA'].id),
            ('bulk_status_unlisted_action', None, None),
            ('edit_finding', 'product', w.projects['p1'].id),
        ]
        for i, (action, target_type, target_id) in enumerate(rows):
            log_row(self.db, self.dev, action, when=when - timedelta(seconds=10 * i),
                    target_type=target_type, target_id=str(target_id) if target_id is not None else None,
                    detail='DETAIL-MARKER-123 a reason a person wrote')
        return visible

    def _feed(self, html):
        block = html.split('data-profile-feed>', 1)[1].split('id="account"', 1)[0]
        return {m.group(1): m.group(2) for m in re.finditer(r'<li data-feed-action="([a-z_]+)">(.*?)</li>', block, re.S)}

    def test_feed_has_a_sentence_per_action_and_links_only_what_the_person_may_open(self):
        visible = self._seed_feed()
        html = self._overview()
        self.assertNotIn('DETAIL-MARKER-123', html)
        self.assertNotIn('SECRET-P2', html)
        feed = self._feed(html)
        self.assertEqual(list(feed), ['mark_false_positive', 'status_change', 'note_add', 'risk_acceptance_requested',
                                      'risk_acceptance_approved', 'bulk_status_unlisted_action', 'edit_finding'])
        self.assertIn('Marked a finding as a false positive', feed['mark_false_positive'])
        self.assertRegex(feed['mark_false_positive'], r'<a href="/finding/%d">Visible p1 finding</a>' % visible.id)
        # A target in a Project the person cannot see: plain words, no link, no title.
        self.assertIn('Changed the status of a finding', feed['status_change'])
        self.assertIn('a finding (you have no access to it)', feed['status_change'])
        self.assertNotIn('<a ', feed['status_change'])
        # A target that is gone.
        self.assertIn('(deleted)', feed['note_add'])
        self.assertNotIn('<a ', feed['note_add'])
        # A risk acceptance they may open links to the list; one in a Project they cannot see does not.
        self.assertRegex(feed['risk_acceptance_requested'], r'<a href="/risk-acceptances/">Visible RA</a>')
        self.assertIn('a record (you have no access to it)', feed['risk_acceptance_approved'])
        self.assertNotIn('<a ', feed['risk_acceptance_approved'])
        # An action nobody wrote a sentence for reads as its name; it names no target.
        self.assertIn('Bulk status unlisted action', feed['bulk_status_unlisted_action'])
        self.assertNotIn('profile-feed-target', feed['bulk_status_unlisted_action'])
        # A Project target links to the Project.
        self.assertRegex(feed['edit_finding'], r'<a href="/project/%d">pg-p1</a>' % self.world.projects['p1'].id)
        self.assertIn('Edited a finding', feed['edit_finding'])
        self.assertRegex(html, r'Your last 7 actions, newest first\.')

    def test_feed_times_are_in_the_instance_zone(self):
        log_row(self.db, self.dev, 'note_add')
        log_row(self.db, self.dev, 'note_add', when=now_naive() - timedelta(days=4))
        html = self._overview()
        times = re.findall(r'<time datetime="([^"]+)" title="([^"]+)">([^<]+)</time>', html)
        self.assertEqual(len(times), 2)
        self.assertRegex(times[0][2], r'^Today \d\d:\d\d$')
        self.assertRegex(times[1][2], r'^\w{3} \d{1,2}, \d{4}$')
        self.assertTrue(times[0][0].endswith('+00:00'))

    def test_feed_empty_state(self):
        html = self._overview('pg-new')
        self.assertIn('data-profile-feed-empty', html)
        self.assertIn('No actions yet', html)
        self.assertNotIn('<ol class="profile-feed">', html)

    # -- a second person's data never shows --------------------------------------------------------------------

    def test_another_persons_rows_and_names_never_show(self):
        other = self.world.users['pg-other']
        secret = self.world.findings['SECRET-P2-FINDING']
        for _ in range(5):
            log_row(self.db, other, 'note_add', target_type='finding', target_id=str(secret.id))
        log_row(self.db, other, 'login', when=datetime(2020, 1, 2, 3, 4))
        log_row(self.db, self.dev, 'note_add')
        html = self._page()
        for marker in ('SECRET-P2', 'pg-other', 'Person pg-other', 'pg-p2'):
            self.assertNotIn(marker, html)
        feed = self._feed(html)
        self.assertEqual(list(feed), ['note_add'])
        self.assertIn('1 action in the last 12 months.', ' '.join(self._overview().split()))
        self.assertRegex(html, r'data-profile-member-since>\s*Unknown\s*<')

    # -- Account lists -----------------------------------------------------------------------------------------

    def test_account_lists_sit_in_the_overview_with_their_hooks(self):
        html = self._page()
        overview = self._panels(html)['overview']
        account = overview.split('id="account"', 1)[1]
        self.assertIn('data-profile-projects>', account)
        self.assertRegex(account, r'pg-p1</a>\s*<span[^>]*>\s*<span>Developer</span>')
        self.assertIn('data-profile-products-none', account)
        self.assertRegex(account, r'pg-team</a>\s*<span[^>]*>\s*<span>Owner</span>')

    def test_no_project_and_no_team_empty_lists(self):
        account = self._overview('pg-new').split('id="account"', 1)[1]
        for hook in ('data-profile-products-none', 'data-profile-projects-none', 'data-profile-teams-none'):
            self.assertIn(hook, account)


if __name__ == '__main__':
    unittest.main()
