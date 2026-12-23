"""MCON-06 item 2: a metrics page's totals and the findings list they lead to.

The live spot check is "the Posture total equals the findings list's count; the Flow New + Onboarding equals the list
for the same dates". This file is that check, run on a realistic data set (mixed severities; closed, duplicate,
false-positive, risk-accepted and out-of-scope rows; dependency findings; an excluded portfolio and an
out-of-development project), so the person only has to look.

What the pages link to, and what they do not:

* Posture renders a link on every row's open count (a project row, or an environment row inside one project), and the
  page's own severity filter narrows those same links. Since the MCON-06 links its headline totals are links too
  (Open findings, the four severities, Urgent, KEV, High EPSS, Past SLA). Every link carries the page's scope and
  `category=vulnerability`; without a chosen project it also carries `counted=metrics`. "The total" is checked both as
  the list each headline link opens and as the sum of the lists its rows open, in every scope and for every severity.
  Each link is parsed out of the page and requested; no URL is written by hand.
* Flow links its New + Onboarding total to the list of the findings first reported in the range (the page's dates and
  scope, `status=all`, `category=vulnerability`, `counted=metrics` without a chosen project). Fixed and the other
  movements have no list: the findings list has no filter for the day something happened. A bare `/findings` request
  with the same dates (what a person typed before the links) is checked too, against the rule that explains the gap.

Where the list and a page differ by rule, the difference is asserted exactly rather than hidden (see the
`...differ_by_rule` tests): a licence finding is shown by the list and left out of every vulnerability count
(FDI-00 decision 7), a duplicate is neither New nor Onboarding, and the list does not apply the portfolio exclusion
or the out-of-development flag that every metrics total does.
"""
import html as html_lib
import os
import re
import sys
import unittest
from datetime import date, datetime, time, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding,
    NativeFindingLifecycleEvent, NativeProjectMember, NativeVulnIntel, SLAInstanceConfig,
)

# Matches the severities a person can pick on the metrics pages.
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')


class _MetricsListFixture(unittest.TestCase):
    """Four projects, two of which no metrics total counts.

    alpha-api (two environments) and beta-web are counted. gamma-lab belongs to the excluded portfolio and delta-old
    is flagged out of development; both hold open findings, and the findings list shows them regardless.
    """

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

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('EXCLUDED_TYPES', 'Excluded Portfolio', 'Excluded types')
        settings.set('INCLUDED_PROJECTS', '', 'Exceptions')

        self.admin = User(id="admin-mcon06", name="Admin", email="admin@mcon06.test")
        self.admin.role = "admin"
        self.dev = User(id="dev-mcon06", name="Dev", email="dev@mcon06.test")
        self.dev.role = "developer"
        db.session.add_all([self.admin, self.dev])

        counted = NativeProduct(name="Counted Portfolio")
        excluded = NativeProduct(name="Excluded Portfolio")
        db.session.add_all([counted, excluded]); db.session.flush()
        self.alpha = NativeProject(name="alpha-api", prod_type_id=counted.id)
        self.beta = NativeProject(name="beta-web", prod_type_id=counted.id)
        self.gamma = NativeProject(name="gamma-lab", prod_type_id=excluded.id)
        self.delta = NativeProject(name="delta-old", prod_type_id=counted.id, out_of_development=True)
        db.session.add_all([self.alpha, self.beta, self.gamma, self.delta]); db.session.flush()
        self.alpha_dev = NativeEnvironment(name="Development", product_id=self.alpha.id)
        self.alpha_rel = NativeEnvironment(name="Tag Release", product_id=self.alpha.id)
        self.beta_env = NativeEnvironment(name="Development", product_id=self.beta.id)
        self.gamma_env = NativeEnvironment(name="Development", product_id=self.gamma.id)
        self.delta_env = NativeEnvironment(name="Development", product_id=self.delta.id)
        db.session.add_all([self.alpha_dev, self.alpha_rel, self.beta_env, self.gamma_env, self.delta_env])
        db.session.flush()
        self.tool = NativeScanTool(name="Trivy Scan")
        db.session.add(self.tool); db.session.flush()
        self.excluded_ids = {self.gamma.id, self.delta.id}

        # Each environment has a first import (its findings are Onboarding) and, where it has a second, the findings
        # of that one are New.
        a1, a2 = self._test(self.alpha_dev), self._test(self.alpha_dev)
        r1, r2 = self._test(self.alpha_rel), self._test(self.alpha_rel)
        b1 = self._test(self.beta_env)
        g1 = self._test(self.gamma_env)
        d1, d2 = self._test(self.delta_env), self._test(self.delta_env)

        # alpha / Development, first import. Open: Critical (old), two dependency Highs, Medium, Info.
        self._f(a1, 'Critical', 40)
        self._f(a1, 'High', 20, tags=['sca'])
        self._f(a1, 'High', 20, tags=['os-package'])
        self._f(a1, 'Medium', 25)
        self._f(a1, 'Info', 25)
        # ... and the rows that are not open risk: false positive (flag only), closed, closed with the open flag left
        # on, out of scope, risk accepted, and an old duplicate.
        self._f(a1, 'Medium', 22, false_p=True)
        self._f(a1, 'High', 22, mitigated_ago=1)
        self._f(a1, 'Medium', 22, mitigated_ago=1, active=True)
        self._f(a1, 'Low', 22, out_of_scope=True)
        self._f(a1, 'Critical', 21, risk_accepted=True)
        self._f(a1, 'Low', 60, duplicate=True)
        # alpha / Development, second import (New): three open, a risk-accepted one, one fixed.
        self._f(a2, 'Critical', 3)
        self._f(a2, 'High', 3)
        self._f(a2, 'Low', 10)
        self._f(a2, 'High', 5, risk_accepted=True, active=False)
        fixed = self._f(a2, 'Medium', 6, mitigated_ago=1)
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=fixed.id, event_type='mitigated', old_state='active', new_state='mitigated',
            created_at=datetime.combine(date.today() - timedelta(days=1), time(12, 0))))
        # alpha / Tag Release.
        self._f(r1, 'High', 28)
        self._f(r1, 'High', 28)
        self._f(r1, 'Low', 60)
        self._f(r2, 'Medium', 1)
        self._f(r2, 'Critical', 2, false_p=True, active=False)
        # beta: one import, so everything is Onboarding.
        self._f(b1, 'Critical', 15)
        self._f(b1, 'Critical', 15)
        self._f(b1, 'Low', 15)
        self._f(b1, 'Low', 15, false_p=True, active=False)
        self._f(b1, 'Low', 12, mitigated_ago=3)
        # The two projects no total counts.
        for _ in range(3):
            self._f(g1, 'High', 10)
        self._f(g1, 'Medium', 8, mitigated_ago=2)
        self._f(d1, 'Critical', 10)
        self._f(d1, 'Critical', 10)
        self._f(d2, 'High', 2)

        db.session.add(NativeProjectMember(product_id=self.beta.id, user_id=self.dev.id, access_level='developer'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- building ---------------------------------------------------------------

    def _test(self, env):
        t = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title="Trivy", scan_date=date.today())
        db.session.add(t); db.session.flush()
        return t

    def _f(self, test, severity, age, *, mitigated_ago=None, tags=None, **flags):
        today = date.today()
        fields = dict(test_id=test.id, title=f"{severity} {age}d", severity=severity, date=today - timedelta(days=age),
                      active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        if tags is not None:
            fields['tags'] = tags
        if mitigated_ago is not None:
            fields['active'] = False
            fields['mitigated'] = datetime.combine(today - timedelta(days=mitigated_ago), time(12, 0))
        fields.update(flags)
        f = NativeFinding(**fields)
        db.session.add(f); db.session.flush()
        return f

    def _add_licence_and_duplicate_rows(self):
        """Findings the list shows and no vulnerability count includes, inside every window."""
        a2 = db.session.query(NativeTest).filter_by(environment_id=self.alpha_dev.id).order_by(NativeTest.id.desc()).first()
        b1 = db.session.query(NativeTest).filter_by(environment_id=self.beta_env.id).first()
        self._f(a2, 'High', 4, tags=['license'])         # open licence obligation in alpha / Development
        self._f(a2, 'Low', 4, duplicate=True)            # a duplicate of something else
        self._f(b1, 'Medium', 14, tags=['license'])      # open licence obligation in beta
        db.session.commit()

    def _add_signal_rows(self):
        """Urgent, KEV, High EPSS and past-SLA findings: counted ones in alpha / beta, and the same signals on a project
        no total counts and on a licence obligation, which a headline link must not open."""
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
            if row is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=True))
            else:
                row.enabled = True
        db.session.add_all([NativeVulnIntel(cve='CVE-2026-1001', kev_listed=True, epss_score=0.02),
                            NativeVulnIntel(cve='CVE-2026-1002', kev_listed=False, epss_score=0.9)])
        from datetime import timezone
        overdue = datetime.now(timezone.utc).date() - timedelta(days=3)
        a2 = db.session.query(NativeTest).filter_by(environment_id=self.alpha_dev.id).order_by(NativeTest.id.desc()).first()
        r1 = db.session.query(NativeTest).filter_by(environment_id=self.alpha_rel.id).first()
        b1 = db.session.query(NativeTest).filter_by(environment_id=self.beta_env.id).first()
        g1 = db.session.query(NativeTest).filter_by(environment_id=self.gamma_env.id).first()
        self._f(a2, 'Critical', 4, cve='CVE-2026-1001', risk_level='urgent', sla_expiration_date=overdue)
        self._f(r1, 'High', 4, cve='CVE-2026-1002', sla_expiration_date=overdue)
        self._f(b1, 'High', 6, cve='CVE-2026-1001', risk_level='urgent')
        self._f(g1, 'Critical', 4, cve='CVE-2026-1001', risk_level='urgent', sla_expiration_date=overdue)
        self._f(b1, 'High', 6, cve='CVE-2026-1001', risk_level='urgent', tags=['license'], sla_expiration_date=overdue)
        db.session.commit()

    # -- requesting -------------------------------------------------------------

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _page(self, path, user=None):
        self._login(user or self.admin)
        res = self.client.get(path)
        self.assertEqual(res.status_code, 200, f'{path}: {res.data[:300]!r}')
        return res.data.decode()

    def _list_count(self, url, user=None):
        """The findings list's own count for `url`: the line under its title, read off the rendered page."""
        self._login(user or self.admin)
        res = self.client.get(url)
        self.assertEqual(res.status_code, 200, f'{url}: {res.data[:300]!r}')
        body = res.data.decode()
        m = re.search(r'<span class="m fw-semibold text-dark">([\d,]+)</span> findings? matching this view', body)
        self.assertIsNotNone(m, f'{url}: the list shows no count')
        return int(m.group(1).replace(',', ''))

    @staticmethod
    def _kpis(body):
        return dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([+\-\d,]+)\s*</div>', body))

    @staticmethod
    def _kpi_links(body):
        """{label: (value, href or None)} of every kpi_strip cell on the page; a linked cell carries its stretched link."""
        cells = re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([+\-\d,]+)\s*</div>\s*'
            r'(?:<a href="([^"]+)" class="kpi-link)?', body)
        return {label: (int(value.replace(',', '').replace('+', '')), html_lib.unescape(href) if href else None)
                for label, value, href in cells}

    # -- the rows, read straight off the database (not through any service) ------

    def _rows(self):
        return (db.session.query(NativeFinding, NativeEnvironment.product_id, NativeEnvironment.id)
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id).all())

    @staticmethod
    def _is_licence(f):
        return 'license' in (f.tags or [])

    @staticmethod
    def _is_open(f):
        return (f.active and f.mitigated is None and not f.false_p and not f.duplicate
                and not f.out_of_scope and not f.risk_accepted)


class PostureTotalsMatchTheListsTestCase(_MetricsListFixture):
    """Posture: the open total, and each severity's, against the lists the page's own links open."""

    ROW_LINK = re.compile(
        r'<td class="text-end m fw-semibold" data-sort="(\d+)"><a href="([^"]+)"[^>]*>([\d,]+)</a></td>')

    def _row_links(self, body):
        """(shown count, href) of every row's open-count link in the page's table, in table order."""
        table = body[body.index('id="postureTable"'):]
        return [(int(shown.replace(',', '')), html_lib.unescape(href))
                for _sort, href, shown in self.ROW_LINK.findall(table)]

    def _linked_total(self, qs='', user=None):
        """Open the page, follow every row link, check each against its shown count and return (headline, sum)."""
        body = self._page('/metrics/posture' + qs, user)
        links = self._row_links(body)
        self.assertTrue(links, f'{qs}: no row link rendered')
        total = 0
        for shown, href in links:
            self.assertEqual(self._list_count(href, user), shown, f'{qs}: {href}')
            total += shown
        headline = int(self._kpis(body)['Open findings'].replace(',', ''))
        return headline, total, len(links), body

    # -- a page's total is the sum of the lists its links open ---------------------

    def test_global_open_total_equals_the_lists_its_rows_open(self):
        headline, linked, rows, body = self._linked_total()
        self.assertEqual(rows, 2, 'only alpha-api and beta-web are counted')
        self.assertEqual((headline, linked), (15, 15))
        table = body[body.index('id="postureTable"'):]
        for name in ('gamma-lab', 'delta-old'):
            self.assertNotIn(name, table)

    def test_each_severity_total_equals_the_lists_the_filtered_page_opens(self):
        unfiltered = self._kpis(self._page('/metrics/posture'))
        expected = {'Critical': 4, 'High': 5, 'Medium': 2, 'Low': 3, 'Info': 1}
        summed = 0
        for severity in SEVERITIES:
            headline, linked, _rows, body = self._linked_total(f'?severity={severity}')
            self.assertEqual((headline, linked), (expected[severity], expected[severity]), severity)
            for shown, href in self._row_links(body):
                self.assertIn(f'severity={severity}', href)
            if severity != 'Info':   # the unfiltered headline has no Info card
                self.assertEqual(int(unfiltered[severity]), headline, f'{severity} card vs filtered page')
            summed += headline
        self.assertEqual(summed, int(unfiltered['Open findings'].replace(',', '')))

    def test_one_project_scope_environment_rows_equal_their_lists(self):
        qs = f'?product_id={self.alpha.id}'
        headline, linked, rows, body = self._linked_total(qs)
        self.assertEqual((headline, linked, rows), (12, 12, 2))
        self.assertEqual(sorted(s for s, _ in self._row_links(body)), [4, 8])
        for severity, expected in (('Critical', 2), ('High', 5), ('Medium', 2), ('Low', 2), ('Info', 1)):
            headline, linked, _rows, _body = self._linked_total(f'{qs}&severity={severity}')
            self.assertEqual((headline, linked), (expected, expected), f'alpha {severity}')

    def test_one_environment_scope_equals_its_list(self):
        qs = f'?product_id={self.alpha.id}&environment_id={self.alpha_rel.id}'
        headline, linked, rows, _body = self._linked_total(qs)
        self.assertEqual((headline, linked, rows), (4, 4, 1))

    def test_a_developer_scope_equals_its_lists(self):
        headline, linked, rows, _body = self._linked_total(user=self.dev)
        self.assertEqual((headline, linked, rows), (3, 3, 1))
        headline, linked, rows, _body = self._linked_total(f'?product_id={self.beta.id}', user=self.dev)
        self.assertEqual((headline, linked, rows), (3, 3, 1))

    # -- where the list and the page differ by rule ------------------------------

    def test_licence_rows_do_not_make_a_linked_list_longer(self):
        """FDI-00 decision 7: the list keeps a licence obligation visible, no vulnerability count includes it.

        A row's link carries `category=vulnerability`, so it lists exactly the row's count. The same link without that
        one filter (the list's own default, unchanged) is longer by the licence findings open in that row, and by
        nothing else.
        """
        self._add_licence_and_duplicate_rows()
        licence_open = {}   # environment id -> open licence findings
        for f, _pid, env_id in self._rows():
            if self._is_licence(f) and self._is_open(f):
                licence_open[env_id] = licence_open.get(env_id, 0) + 1
        self.assertEqual(sum(licence_open.values()), 2)

        body = self._page(f'/metrics/posture?product_id={self.alpha.id}')
        diff, bare_diff = {}, {}
        for shown, href in self._row_links(body):
            self.assertIn('category=vulnerability', href)
            env_id = int(re.search(r'environment_id=(\d+)', href).group(1))
            diff[env_id] = self._list_count(href) - shown
            bare_diff[env_id] = self._list_count(href.replace('&category=vulnerability', '')) - shown
        self.assertEqual(diff, {self.alpha_dev.id: 0, self.alpha_rel.id: 0})
        self.assertEqual(bare_diff, {self.alpha_dev.id: licence_open[self.alpha_dev.id], self.alpha_rel.id: 0})
        # The page's own total is unchanged by the licence row: still 12 open vulnerabilities in alpha.
        self.assertEqual(self._kpis(body)['Open findings'], '12')

    def test_the_bare_global_list_differs_by_rule_exactly(self):
        """A person who types /findings (no link) gets the list's default: the page's total plus the open findings of
        the projects no total counts and the open licence obligations; a closed, duplicate, false-positive,
        risk-accepted or out-of-scope row is in neither."""
        self._add_licence_and_duplicate_rows()
        headline = int(self._kpis(self._page('/metrics/posture'))['Open findings'])
        extra_excluded = extra_licence = 0
        for f, pid, _env in self._rows():
            if not self._is_open(f):
                continue
            if pid in self.excluded_ids:
                extra_excluded += 1
            elif self._is_licence(f):
                extra_licence += 1
        self.assertEqual((headline, extra_excluded, extra_licence), (15, 6, 2))
        self.assertEqual(self._list_count('/findings'), headline + extra_excluded + extra_licence)

    # -- the headline totals are links (MCON-06) -----------------------------------

    def _check_headline_links(self, qs='', user=None, expect_linked=()):
        """Every linked headline total opens a list of exactly its number; returns {label: (value, href)}."""
        body = self._page('/metrics/posture' + qs, user)
        cells = self._kpi_links(body)
        for label in ('Open findings', 'Critical', 'High', 'Medium', 'Low', 'Urgent', 'KEV Listed', 'High EPSS', 'Past SLA'):
            self.assertIn(label, cells, f'{qs}: no {label} card')
            value, href = cells[label]
            if not value:
                self.assertIsNone(href, f'{qs}: {label} is 0 and must not link')
                continue
            self.assertIsNotNone(href, f'{qs}: {label} = {value} has no link')
            self.assertEqual(self._list_count(href, user), value, f'{qs}: {label} -> {href}')
        for label in expect_linked:
            self.assertIsNotNone(cells[label][1], f'{qs}: {label} is not linked')
        return cells

    def test_every_headline_total_opens_a_list_of_exactly_its_number(self):
        cells = self._check_headline_links()
        # The "All time" card (METRICS-ALLTIME) draws its three cells with the same macro; tests/test_metrics_alltime.py owns them.
        self.assertEqual({k: v[0] for k, v in cells.items() if k not in ('Findings recorded', 'Open now', 'Closed')},
                         {'Open findings': 15, 'Critical': 4, 'High': 5, 'Medium': 2, 'Low': 3,
                          'Urgent': 0, 'KEV Listed': 0, 'High EPSS': 0, 'Past SLA': 0})
        # The global headline carries the counted-projects scope: the two excluded projects' open findings are not in it.
        self.assertIn('counted=metrics', cells['Open findings'][1])
        self.assertIn('category=vulnerability', cells['Open findings'][1])

    def test_threat_and_sla_totals_open_lists_of_exactly_their_number(self):
        """Urgent, KEV, High EPSS and Past SLA, with the same signals present on an excluded project and on a licence
        obligation: neither is in a total, so neither may be in the list a total opens."""
        self._add_signal_rows()
        cells = self._check_headline_links(expect_linked=('Urgent', 'KEV Listed', 'High EPSS', 'Past SLA'))
        self.assertEqual((cells['Urgent'][0], cells['KEV Listed'][0], cells['High EPSS'][0], cells['Past SLA'][0]),
                         (2, 2, 1, 2))

    def test_headline_links_follow_every_scope(self):
        self._add_signal_rows()
        alpha = f'?product_id={self.alpha.id}'
        self._check_headline_links(alpha)
        self._check_headline_links(f'{alpha}&environment_id={self.alpha_rel.id}')
        self._check_headline_links('?type=Counted+Portfolio')
        for severity in SEVERITIES:
            self._check_headline_links(f'?severity={severity}')
            self._check_headline_links(f'{alpha}&severity={severity}')

    def test_a_developers_headline_links_stay_inside_their_projects(self):
        self._add_signal_rows()
        cells = self._check_headline_links(user=self.dev)
        self.assertEqual(cells['Open findings'][0], 3 + 1)   # beta's three plus the urgent High; the licence row is not counted
        self._check_headline_links(f'?product_id={self.beta.id}', user=self.dev)

    def test_the_scope_note_is_on_the_page(self):
        body = self._page('/metrics/posture')
        self.assertIn('Licence findings, duplicates and projects left out of metrics', body)

    def test_the_findings_list_rejects_an_unknown_counted_value(self):
        self._login(self.admin)
        self.assertEqual(self.client.get('/findings?counted=everything').status_code, 400)
        self.assertEqual(self.client.get('/findings?counted=metrics').status_code, 200)


class FlowTotalsMatchTheListsTestCase(_MetricsListFixture):
    """Flow: New + Onboarding, and Fixed, against the findings list for the same dates and scope."""

    def _flow(self, days, scope_qs='', user=None):
        qs = f'?days={days}' + scope_qs
        kpis = self._kpis(self._page('/metrics/flow' + qs, user))
        to_int = lambda key: int(kpis[key].replace(',', ''))
        return to_int('New'), to_int('Onboarding'), to_int('Fixed')

    @staticmethod
    def _window(days):
        end = date.today()
        return end - timedelta(days=days - 1), end

    def _list_url(self, days, scope_qs='', status='all'):
        start, end = self._window(days)
        return f'/findings?status={status}&start={start.isoformat()}&end={end.isoformat()}{scope_qs}'

    def _gap(self, days, *, project_ids=None, severity=None, mitigated_only=False):
        """What the list shows over the page's number: the findings of the projects no total counts, duplicates and
        licence obligations, counted straight off the rows for the same window and scope."""
        start, end = self._window(days)
        gap = {'excluded': 0, 'duplicate': 0, 'licence': 0}
        for f, pid, _env in self._rows():
            if not (start <= f.date <= end):
                continue
            if project_ids is not None and pid not in project_ids:
                continue
            if severity and f.severity.lower() != severity.lower():
                continue
            if mitigated_only and f.mitigated is None:
                continue
            if pid in self.excluded_ids:
                gap['excluded'] += 1
            elif f.duplicate:
                gap['duplicate'] += 1
            elif self._is_licence(f):
                gap['licence'] += 1
        return gap

    # -- New + Onboarding = the list for the same dates ----------------------------

    def test_new_plus_onboarding_equals_the_list_in_a_project_scope(self):
        # alpha and beta have no duplicate and no licence finding in any window here, so the two are equal outright.
        for label, project, expected in (('alpha', self.alpha, {30: (7, 11), 7: (6, 0)}),
                                         ('beta', self.beta, {30: (0, 5), 7: (0, 0)})):
            for days in (30, 7):
                scope = f'&product_id={project.id}'
                new, onboarding, _fixed = self._flow(days, scope)
                self.assertEqual((new, onboarding), expected[days], f'{label} {days}d')
                self.assertEqual(self._list_count(self._list_url(days, scope)), new + onboarding, f'{label} {days}d')

    def test_new_plus_onboarding_equals_the_list_in_one_environment(self):
        scope = f'&product_id={self.alpha.id}&environment_id={self.alpha_rel.id}'
        new, onboarding, _fixed = self._flow(30, scope)
        self.assertEqual((new, onboarding), (2, 2))
        self.assertEqual(self._list_count(self._list_url(30, scope)), 4)

    def test_new_plus_onboarding_equals_the_list_when_a_severity_is_chosen(self):
        for severity, expected in (('High', (2, 5)), ('Critical', (2, 3)), ('Info', (0, 1))):
            scope = f'&severity={severity}'
            new, onboarding, _fixed = self._flow(30, scope)
            self.assertEqual((new, onboarding), expected, severity)
            gap = self._gap(30, severity=severity)
            self.assertEqual(self._list_count(self._list_url(30, scope)), new + onboarding + sum(gap.values()), severity)

    def test_the_global_list_is_the_page_plus_the_excluded_projects_findings(self):
        """The list has no portfolio exclusion and no out-of-development flag; the page's totals have both."""
        new, onboarding, _fixed = self._flow(30)
        self.assertEqual((new, onboarding), (7, 16))
        gap = self._gap(30)
        self.assertEqual(gap, {'excluded': 7, 'duplicate': 0, 'licence': 0})
        self.assertEqual(self._list_count(self._list_url(30)), new + onboarding + gap['excluded'])

    def test_a_developer_scope_equals_its_list(self):
        new, onboarding, _fixed = self._flow(30, user=self.dev)
        self.assertEqual((new, onboarding), (0, 5))
        url = self._list_url(30, f'&product_id={self.beta.id}')
        self.assertEqual(self._list_count(url, self.dev), new + onboarding)

    # -- Fixed ------------------------------------------------------------------------

    def test_fixed_equals_the_mitigated_list_for_findings_created_inside_the_window(self):
        """The list has no "closed between" filter: its dates are the creation date. Where every fix in the window is
        of a finding created inside it (this data set), `status=mitigated` is the comparable list."""
        for label, project, expected in (('alpha', self.alpha, 3), ('beta', self.beta, 1)):
            scope = f'&product_id={project.id}'
            _new, _onboarding, fixed = self._flow(30, scope)
            self.assertEqual(fixed, expected, label)
            self.assertEqual(self._list_count(self._list_url(30, scope, status='mitigated')), fixed, label)
        _new, _onboarding, fixed = self._flow(30)
        gap = self._gap(30, mitigated_only=True)
        self.assertEqual((fixed, gap['excluded']), (4, 1))
        self.assertEqual(self._list_count(self._list_url(30, status='mitigated')), fixed + gap['excluded'])

    # -- where the list and the page differ by rule ----------------------------------

    def test_duplicates_and_licence_rows_are_in_the_list_and_in_neither_new_nor_onboarding(self):
        before = {days: self._flow(days) for days in (30, 7)}
        self._add_licence_and_duplicate_rows()
        for days in (30, 7):
            self.assertEqual(self._flow(days), before[days], f'{days}d: a duplicate or a licence changed the page')

        scope = f'&product_id={self.alpha.id}'
        new, onboarding, _fixed = self._flow(30, scope)
        gap = self._gap(30, project_ids={self.alpha.id})
        self.assertEqual(gap, {'excluded': 0, 'duplicate': 1, 'licence': 1})
        self.assertEqual(self._list_count(self._list_url(30, scope)), new + onboarding + 2)

        scope = f'&product_id={self.beta.id}'
        new, onboarding, _fixed = self._flow(30, scope)
        gap = self._gap(30, project_ids={self.beta.id})
        self.assertEqual(gap, {'excluded': 0, 'duplicate': 0, 'licence': 1})
        self.assertEqual(self._list_count(self._list_url(30, scope)), new + onboarding + 1)

    # -- New + Onboarding is a link (MCON-06) -------------------------------------------

    def _first_reported(self, days, scope_qs='', user=None):
        """(New + Onboarding, href of the link under the cards or None) as the page renders them."""
        body = self._page(f'/metrics/flow?days={days}{scope_qs}', user)
        new, onboarding, _fixed = self._flow(days, scope_qs, user)
        m = re.search(r'<a href="([^"]+)" data-first-reported-link>', body)
        return new + onboarding, html_lib.unescape(m.group(1)) if m else None, body

    def _check_first_reported(self, days, scope_qs='', user=None):
        total, href, _body = self._first_reported(days, scope_qs, user)
        if not total:
            self.assertIsNone(href, f'{days}d {scope_qs}: 0 must not link')
            return total
        self.assertIsNotNone(href, f'{days}d {scope_qs}: no link')
        self.assertEqual(self._list_count(href, user), total, f'{days}d {scope_qs}: {href}')
        return total

    def test_new_plus_onboarding_link_opens_a_list_of_exactly_that_number(self):
        self.assertEqual(self._check_first_reported(30), 23)
        total, href, _body = self._first_reported(30)
        start, end = self._window(30)
        for part in ('status=all', 'category=vulnerability', 'counted=metrics',
                     f'start={start.isoformat()}', f'end={end.isoformat()}'):
            self.assertIn(part, href)
        self.assertEqual(self._check_first_reported(7), 6)

    def test_the_link_is_exact_where_the_bare_list_is_not(self):
        """With a licence obligation, a duplicate and two projects no total counts, the typed-in list is longer by rule
        and the link still lists exactly New + Onboarding."""
        self._add_licence_and_duplicate_rows()
        for days in (30, 7):
            total = self._check_first_reported(days)
            bare = self._list_count(self._list_url(days))
            gap = self._gap(days)
            self.assertGreater(sum(gap.values()), 0)
            self.assertEqual(bare, total + sum(gap.values()), f'{days}d')

    def test_the_link_follows_project_environment_and_severity_scopes(self):
        self._add_licence_and_duplicate_rows()
        for scope in (f'&product_id={self.alpha.id}', f'&product_id={self.beta.id}',
                      f'&product_id={self.alpha.id}&environment_id={self.alpha_rel.id}',
                      '&type=Counted+Portfolio'):
            for days in (30, 7):
                self._check_first_reported(days, scope)
        for severity in SEVERITIES:
            self._check_first_reported(30, f'&severity={severity}')
            self._check_first_reported(30, f'&product_id={self.alpha.id}&severity={severity}')

    def test_a_developers_link_stays_inside_their_projects(self):
        self._add_licence_and_duplicate_rows()
        self.assertEqual(self._check_first_reported(30, user=self.dev), 5 + 0)
        self._check_first_reported(30, f'&product_id={self.beta.id}', user=self.dev)

    def test_the_scope_note_is_on_the_page(self):
        _total, _href, body = self._first_reported(30)
        self.assertIn('Licence findings, duplicates and projects left out of metrics', body)


if __name__ == '__main__':
    unittest.main()
