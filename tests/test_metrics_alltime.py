"""METRICS-ALLTIME (0.8.26): the "All time" card on Security posture and the Findings page's Open / All control.

Pins that: every finding lands in exactly one state, so total = open + the closed lines, whatever overlaps its flags
have; the card is scoped to the projects the viewer may see; every number links to a Findings list of the same length;
the Findings page offers "Open" (the default, unchanged) and "All, closed included"; bulk checkboxes stay on open
findings in a list that holds closed ones; and the card costs one statement however many projects there are.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeProjectMember, NativeNoFixAutoRA,
)
from services.finding_ledger_service import CLOSED_STATES, alltime_counts, state_of

FIRST_SEEN = datetime(2026, 8, 9, 10, 0, 0)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AllTimeTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="admin-alltime", name="Admin", email="admin@alltime.test")
        self.admin.role = "admin"
        self.dev = User(id="dev-alltime", name="Dev", email="dev@alltime.test")
        self.dev.role = "developer"
        db.session.add_all([self.admin, self.dev])

        self.portfolio = NativeProduct(name="Alltime Portfolio")
        db.session.add(self.portfolio)
        db.session.flush()
        self.tool = NativeScanTool(name="Trivy Scan")
        db.session.add(self.tool)
        db.session.flush()
        self.alpha, self.alpha_env, self.alpha_test = self._project("alpha-api")
        self.beta, self.beta_env, self.beta_test = self._project("beta-web")
        db.session.add(NativeProjectMember(product_id=self.beta.id, user_id=self.dev.id, access_level='developer'))

        self.ids = {}
        a = self.alpha_test
        mitigated = _now() - timedelta(days=3)
        # alpha: every state, with the overlaps a real database has.
        self.ids['open'] = [self._f(a, 'Critical', created=FIRST_SEEN).id, self._f(a, 'High').id]
        self.ids['mitigated'] = [self._f(a, 'High', active=False, mitigated=mitigated).id]
        # false positive AND mitigated, duplicate AND false positive: both false positive
        self.ids['false_positive'] = [self._f(a, 'Medium', false_p=True, active=False, mitigated=mitigated).id,
                                      self._f(a, 'Low', false_p=True, duplicate=True, active=False).id]
        # duplicate AND mitigated: duplicate
        self.ids['duplicate'] = [self._f(a, 'Low', duplicate=True, active=False, mitigated=mitigated).id]
        # out of scope AND risk accepted: out of scope
        self.ids['out_of_scope'] = [self._f(a, 'Low', out_of_scope=True, risk_accepted=True, active=False).id]
        # risk accepted by a person; one with a retired awaiting-fix row (not in force): still a person's
        accepted = self._f(a, 'High', risk_accepted=True, active=False)
        retired = self._f(a, 'High', risk_accepted=True, active=False)
        self._no_fix_row(retired, 'fix_available')
        self.ids['accepted'] = [accepted.id, retired.id]
        # risk accepted AND mitigated, awaiting a fix
        waiting = self._f(a, 'High', risk_accepted=True, active=False, mitigated=mitigated)
        self._no_fix_row(waiting, 'active')
        self.ids['awaiting_fix'] = [waiting.id]
        # inactive, no flag, never mitigated
        self.ids['other'] = [self._f(a, 'Low', active=False).id]
        # beta (the developer's project): one open, one false positive
        b = self.beta_test
        self.ids['open'].append(self._f(b, 'Low').id)
        self.ids['false_positive'].append(self._f(b, 'Medium', false_p=True, active=False).id)
        db.session.commit()
        self.alpha_n = 11
        self.beta_n = 2
        self._login(self.admin)

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------------------------------

    def _project(self, name):
        project = NativeProject(name=name, prod_type_id=self.portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name="Development", product_id=project.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title="Trivy", scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        return project, env, test

    def _f(self, test, severity, **flags):
        fields = dict(test_id=test.id, title=f"{severity} finding", severity=severity, date=date.today(), active=True,
                      false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        fields.update(flags)
        finding = NativeFinding(**fields)
        db.session.add(finding)
        db.session.flush()
        return finding

    def _no_fix_row(self, finding, status):
        db.session.add(NativeNoFixAutoRA(finding_id=finding.id, ecosystem='npm', package_name='left-pad',
                                         installed_version='1.0.0', status=status))
        db.session.flush()

    def _expected(self, *, beta_only=False):
        counts = {s: len(v) for s, v in self.ids.items()}
        if beta_only:
            return {'open': 1, 'false_positive': 1, **{s: 0 for s in CLOSED_STATES if s != 'false_positive'}}
        return counts

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _posture(self, user=None, qs=''):
        self._login(user or self.admin)
        res = self.client.get('/metrics/posture' + qs)
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode()

    @staticmethod
    def _card(body):
        """{state: (count, href)} of the closed lines plus the three headline cells, read from the page."""
        card = body[body.index('data-testid="alltime-card"'):]
        card = card[:card.index('</section>')]
        lines = {}
        for state, block in re.findall(r'data-alltime-state="(\w+)">(.*?)</div>', card, flags=re.S):
            m = re.search(r'<a href="([^"]+)"[^>]*>([\d,]+)</a>', block)
            lines[state] = (int(m.group(2).replace(',', '')), m.group(1).replace('&amp;', '&')) if m else (0, None)
        cells = {}
        for label, value, href in re.findall(
                r'<div class="u text-muted"[^>]*>([^<]+)</div>\s*<div class="m"[^>]*>\s*([\d,]+)\s*</div>\s*'
                r'(?:<a href="([^"]*)")?', card):
            cells[label] = (int(value.replace(',', '')), href.replace('&amp;', '&') if href else None)
        return cells, lines, card

    def _list_count(self, url):
        res = self.client.get(url)
        self.assertEqual(res.status_code, 200, url)
        m = re.search(r'<span class="m fw-semibold text-dark">([\d,]+)</span>', res.data.decode())
        self.assertIsNotNone(m, url)
        return int(m.group(1).replace(',', ''))

    # -- the counts -------------------------------------------------------------------------------

    def test_every_finding_is_in_exactly_one_state_and_the_states_add_up(self):
        counts = alltime_counts(db.session, project_ids=[self.alpha.id, self.beta.id])
        expected = self._expected()
        for state, n in expected.items():
            self.assertEqual(counts[state], n, state)
        self.assertEqual(counts['total'], self.alpha_n + self.beta_n)
        self.assertEqual(counts['total'], counts['open'] + sum(counts[s] for s in CLOSED_STATES))
        self.assertEqual(db.session.query(NativeFinding).count(), counts['total'])

    def test_the_first_finding_is_the_oldest_created(self):
        counts = alltime_counts(db.session, project_ids=[self.alpha.id])
        self.assertEqual(counts['first_seen'], FIRST_SEEN)

    def test_scope_by_environment_severity_and_nothing(self):
        env = alltime_counts(db.session, project_ids=[self.alpha.id, self.beta.id], environment_id=self.beta_env.id)
        self.assertEqual((env['total'], env['open'], env['false_positive']), (2, 1, 1))
        crit = alltime_counts(db.session, project_ids=[self.alpha.id], severity='critical')
        self.assertEqual((crit['total'], crit['open']), (1, 1))
        none = alltime_counts(db.session, project_ids=[])
        self.assertEqual((none['total'], none['open'], none['first_seen']), (0, 0, None))

    def test_state_of_a_row_matches_the_sql_states(self):
        rows = db.session.query(NativeFinding).all()
        awaiting = set(self.ids['awaiting_fix'])
        by_state = {}
        for f in rows:
            row = dict(false_p=f.false_p, duplicate=f.duplicate, out_of_scope=f.out_of_scope,
                       risk_accepted=f.risk_accepted, active=f.active, mitigated=f.mitigated)
            by_state.setdefault(state_of(row, f.id in awaiting), set()).add(f.id)
        for state, ids in self.ids.items():
            self.assertEqual(by_state.get(state, set()), set(ids), state)

    # -- the card ---------------------------------------------------------------------------------

    def test_the_card_shows_the_counts_for_an_administrator(self):
        cells, lines, card = self._card(self._posture())
        expected = self._expected()
        self.assertEqual(cells['Findings recorded'][0], self.alpha_n + self.beta_n)
        self.assertEqual(cells['Open now'][0], expected['open'])
        self.assertEqual(cells['Closed'][0], sum(expected[s] for s in CLOSED_STATES))
        for state in CLOSED_STATES:
            if state == 'other' and not expected[state]:
                continue
            self.assertEqual(lines[state][0], expected[state], state)
        self.assertEqual(cells['Findings recorded'][0], cells['Open now'][0] + sum(c for c, _ in lines.values()))
        self.assertIn('Aug 9, 2026', card)
        self.assertNotIn('%', re.sub(r'<[^>]+>', '', card).replace('(unsaved', ''))

    def test_a_user_with_one_grant_counts_only_that_project(self):
        cells, lines, _ = self._card(self._posture(user=self.dev))
        expected = self._expected(beta_only=True)
        self.assertEqual(cells['Findings recorded'][0], self.beta_n)
        self.assertEqual(cells['Open now'][0], 1)
        self.assertEqual(lines['false_positive'][0], 1)
        self.assertEqual(sum(c for c, _ in lines.values()), sum(expected[s] for s in CLOSED_STATES))

    def test_the_card_follows_the_page_filters(self):
        cells, lines, _ = self._card(self._posture(qs=f'?product_id={self.beta.id}'))
        self.assertEqual(cells['Findings recorded'][0], self.beta_n)
        cells, _, _ = self._card(self._posture(qs='?severity=Critical'))
        self.assertEqual((cells['Findings recorded'][0], cells['Open now'][0]), (1, 1))

    def test_every_link_opens_a_list_of_the_same_length(self):
        for user in (self.admin, self.dev):
            body = self._posture(user=user)
            cells, lines, _ = self._card(body)
            self._login(user)
            for label, (count, href) in cells.items():
                self.assertTrue(href, label)
                self.assertEqual(self._list_count(href), count, f'{user.id} {label} -> {href}')
            for state, (count, href) in lines.items():
                if count:
                    self.assertEqual(self._list_count(href), count, f'{user.id} {state} -> {href}')

    def test_the_links_carry_the_state_and_the_scope(self):
        cells, lines, _ = self._card(self._posture())
        total = parse_qs(urlparse(cells['Findings recorded'][1]).query)
        self.assertEqual(total.get('status'), ['all'])
        self.assertEqual(total.get('counted'), ['metrics'])
        self.assertEqual(parse_qs(urlparse(cells['Closed'][1]).query).get('closed'), ['closed'])
        self.assertNotIn('closed', parse_qs(urlparse(cells['Open now'][1]).query))
        for state in CLOSED_STATES:
            if lines.get(state, (0, None))[0]:
                self.assertEqual(parse_qs(urlparse(lines[state][1]).query).get('closed'), [state], state)
        project = self._card(self._posture(qs=f'?product_id={self.beta.id}'))[0]
        query = parse_qs(urlparse(project['Findings recorded'][1]).query)
        self.assertEqual(query.get('product_id'), [str(self.beta.id)])
        self.assertNotIn('counted', query)

    def test_a_grant_less_user_sees_an_empty_card(self):
        nobody = User(id="nobody-alltime", name="Nobody", email="n@alltime.test")
        nobody.role = "developer"
        db.session.add(nobody)
        db.session.commit()
        body = self._posture(user=nobody)
        self.assertIn('No findings have been recorded for this view yet.', body)

    # -- the Findings page ------------------------------------------------------------------------

    def _findings(self, qs='', user=None):
        self._login(user or self.admin)
        res = self.client.get('/findings' + qs)
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode()

    def test_the_default_list_is_the_open_findings_and_says_nothing_new(self):
        body = self._findings()
        self.assertEqual(self._list_count('/findings'), len(self.ids['open']))
        self.assertIn('data-testid="findings-status-control"', body)
        self.assertIn('All, closed included', body)
        self.assertNotIn('closed ones included', body)
        self.assertNotIn('data-finding-state', body)
        control = body[body.index('data-testid="findings-status-control"'):]
        control = control[:control.index('</div>\n</div>')]
        self.assertRegex(control, r'segmented-item[^>]*active[^>]*>\s*<span>Open</span>')

    def test_status_all_lists_the_closed_findings_and_names_the_set(self):
        body = self._findings('?status=all')
        self.assertEqual(self._list_count('/findings?status=all'), self.alpha_n + self.beta_n)
        self.assertIn('closed ones included', body)
        control = body[body.index('data-testid="findings-status-control"'):]
        control = control[:control.index('</div>\n</div>')]
        self.assertRegex(control, r'segmented-item[^>]*active[^>]*>\s*<span>All, closed included</span>')
        for state in ('false_positive', 'duplicate', 'out_of_scope', 'accepted', 'awaiting_fix', 'mitigated', 'other'):
            self.assertIn(f'data-finding-state="{state}"', body, state)

    def test_closed_filter_lists_one_state_and_other_filters_still_work(self):
        self.assertEqual(self._list_count('/findings?closed=awaiting_fix'), 1)
        self.assertEqual(self._list_count('/findings?closed=false_positive'), len(self.ids['false_positive']))
        self.assertEqual(self._list_count('/findings?closed=closed'),
                         sum(len(v) for s, v in self.ids.items() if s != 'open'))
        self.assertEqual(self._list_count('/findings?closed=open'), len(self.ids['open']))
        # status=all with a severity, a project, a search and the false-positive filter
        self.assertEqual(self._list_count('/findings?status=all&severity=Critical'), 1)
        self.assertEqual(self._list_count(f'/findings?status=all&product_id={self.beta.id}'), self.beta_n)
        self.assertEqual(self._list_count('/findings?status=all&false_p=false&product_id=%d' % self.beta.id), 1)
        self.assertEqual(self._list_count('/findings?status=all&q=Critical'), 1)
        body = self._findings('?closed=duplicate')
        self.assertIn('closed finding matching this view', body)
        self.assertIn('State: Duplicate', body)

    def test_the_control_links_keep_the_filters_and_drop_the_old_closed_switches(self):
        body = self._findings('?severity=High&closed=duplicate&page=2&active=false')
        links = re.findall(r'class="segmented-item[^"]*"[^>]*>', body)
        hrefs = re.findall(r'<a href="([^"]+)" class="segmented-item', body)
        self.assertEqual(len(hrefs), 5)           # three tabs and the two choices
        open_href, all_href = [h.replace('&amp;', '&') for h in hrefs[-2:]]
        self.assertEqual(open_href, '/findings?severity=High#results')
        self.assertEqual(all_href, '/findings?severity=High&status=all#results')
        self.assertTrue(links)

    def test_an_unknown_closed_value_is_refused_not_dropped(self):
        self._login(self.admin)
        self.assertEqual(self.client.get('/findings?closed=everything').status_code, 400)

    def test_the_filter_form_keeps_the_choice(self):
        body = self._findings('?status=all&closed=duplicate')
        self.assertIn('<input type="hidden" name="status" value="all">', body)
        self.assertIn('<input type="hidden" name="closed" value="duplicate">', body)
        self.assertNotIn('name="status"', self._findings())

    def test_bulk_checkboxes_stay_on_open_findings_when_closed_ones_are_listed(self):
        default = self._findings()
        open_n = len(self.ids['open'])
        # the table and the mobile cards each draw one checkbox per selectable finding
        per_view = default.count('class="form-check-input select-item"')
        self.assertGreater(per_view, 0)
        self.assertIn('data-total-matching', default)
        everything = self._findings('?status=all')
        self.assertEqual(everything.count('class="form-check-input select-item"'), per_view)
        self.assertNotIn('data-total-matching', everything)
        closed_only = self._findings('?closed=closed')
        self.assertNotIn('class="form-check-input select-item"', closed_only)
        self.assertNotIn('data-total-matching', closed_only)
        open_view = self._findings('?closed=open')
        self.assertEqual(open_view.count('class="form-check-input select-item"'), per_view)
        self.assertIn('data-total-matching', open_view)
        self.assertEqual(self._list_count('/findings'), open_n)

    # -- cost -------------------------------------------------------------------------------------

    def _grow(self, projects):
        ids = []
        for i in range(projects):
            project, env, test = self._project(f"grown-{projects}-{i}")
            for _ in range(2):
                self._f(test, 'Low')
            self._f(test, 'Low', false_p=True, active=False)
            ids.append(project.id)
        db.session.commit()
        return ids

    def test_the_card_is_one_statement_whatever_the_number_of_projects(self):
        measured = {}
        for projects in (3, 30):
            ids = self._grow(projects)
            with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
                counts = alltime_counts(db.session, project_ids=ids)
            self.assertEqual(counts['total'], projects * 3)
            measured[projects] = len(seen)
        self.assertEqual(measured, {3: 1, 30: 1})

    def test_the_page_adds_one_select_and_does_not_grow_with_projects(self):
        self._grow(3)
        first = self._page_selects()
        self._grow(27)
        second = self._page_selects()
        self.assertEqual(first, second, 'the posture page issues the same number of SELECTs with 3 and with 30 more projects')

    def _page_selects(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
            res = client.get('/metrics/posture')
        self.assertEqual(res.status_code, 200)
        return len(seen)


if __name__ == '__main__':
    unittest.main()
