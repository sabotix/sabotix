"""PERF (findings workbench): `/findings`, `/triage` and `/my-queue` must not change a row, a count, an order or a
filter result while they get faster.

Where the time went (VM benchmark, 133k findings, EXPLAIN ANALYZE): the KPI strip's one aggregate statement read the
whole n_vuln_intel table (~390,000 rows) into a hash to count the KEV-listed CVEs, 58 of its ~95 ms; the page
statement joined the test, environment, project and tool of every finding the filters matched before it sorted them and
kept 50 (138 ms for `status=all`, 100 ms for `breached=true`, which has no index to read the order from).

Now the KEV count joins only the KEV-listed CVEs (a hash of a few thousand rows, not of the whole table), the counts
reuse the filters' test / environment joins instead of joining both again, and the page is chosen on the narrow rows
(`id`) and then loaded by id.

The oracle is the retired code, kept here as the two seams it differed in: the single-statement page load, and the
aggregate over the whole n_vuln_intel outer join with the aliased second join of test and environment. The page HTML
and every number are compared for an admin and for a viewer scoped to part of the projects.

Every finding gets a distinct (priority, date) pair, so the order is a total order and "the same order" is a plain
equality (rows tied on both are in no defined order, before or after).
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import case, func
from sqlalchemy.orm import aliased
from werkzeug.datastructures import MultiDict

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.native import (
    NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeProjectMember, NativeScanTool,
    NativeTest, NativeVulnIntel, SLAInstanceConfig, SLAProductConfig, SLAProjectConfig,
)
from services.advisory_identity import effective_cve_expr
from services.findings_service import FindingsService
from services.sla_service import SLAService

TODAY = datetime.now(timezone.utc).date()


def _old_load_page(self, query, page_options, offset_val, per_page):
    """The retired page load: one statement, the eager joins and the row for every matching finding, then LIMIT."""
    return query.options(*page_options).offset(offset_val).limit(per_page).all()


def _old_get_finding_counts(self, **filter_kwargs):
    """The retired aggregate: n_vuln_intel outer-joined whole, the test and the environment always joined again."""
    filter_kwargs = dict(filter_kwargs)
    for key in ('page', 'per_page', 'sort_by', 'limit', 'return_total'):
        filter_kwargs.pop(key, None)
    base_q = self._build_findings_query(**filter_kwargs)
    has_intel_join = bool(
        filter_kwargs.get('exploitable_only')
        or filter_kwargs.get('preset') in ('exploitable', 'kev_listed', 'high_epss', 'high_epss_only')
        or filter_kwargs.get('kev_only') or filter_kwargs.get('high_epss_only') or filter_kwargs.get('kev')
        or filter_kwargs.get('kev_listed') or filter_kwargs.get('high_epss'))
    q_intel = base_q
    if not has_intel_join:
        q_intel = q_intel.outerjoin(NativeVulnIntel, effective_cve_expr() == NativeVulnIntel.cve)
    breach_test, breach_env = aliased(NativeTest), aliased(NativeEnvironment)
    pairs = SLAService.enabled_pairs_table('sla_enabled_pairs_counts')
    q_intel = (q_intel.join(breach_test, NativeFinding.test_id == breach_test.id)
               .join(breach_env, breach_test.environment_id == breach_env.id)
               .outerjoin(pairs, SLAService.pairs_join_condition(pairs, breach_env.product_id, NativeFinding.severity)))
    row = q_intel.with_entities(
        func.count(NativeFinding.id).label('total'),
        func.count(case((NativeFinding.risk_level == 'urgent', 1))).label('urgent'),
        func.count(case((NativeFinding.risk_level == 'needs_action', 1))).label('needs_action'),
        func.count(case((NativeFinding.risk_level == 'medium', 1))).label('medium'),
        func.count(case((NativeFinding.risk_level == 'low', 1))).label('low'),
        func.count(case(((NativeFinding.risk_level.is_(None)
                          | ~NativeFinding.risk_level.in_(['urgent', 'needs_action', 'medium', 'low'])), 1))).label('no_score'),
        func.count(case((NativeVulnIntel.kev_listed.is_(True), 1))).label('kev'),
        func.count(case((NativeFinding.under_review.is_(True), 1))).label('unreviewed'),
        func.count(case((SLAService.breach_filter(breach_env.product_id, NativeFinding.severity, pairs=pairs), 1))
                   ).label('sla_breached'),
    ).first()
    return {'total': row.total, 'urgent': row.urgent, 'needs_action': row.needs_action, 'medium': row.medium,
            'low': row.low, 'no_score': row.no_score, 'sla_breached': row.sla_breached, 'kev': row.kev,
            'unreviewed': row.unreviewed}


def _retired_code():
    return (mock.patch.object(FindingsService, '_load_page', _old_load_page),
            mock.patch.object(FindingsService, 'get_finding_counts', _old_get_finding_counts))


class FindingsAllPerfTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()

        self.admin = User(id='fa-admin', name='FA Admin', email='admin@fa.test')
        self.admin.role = 'admin'
        self.viewer = User(id='fa-viewer', name='FA Viewer', email='viewer@fa.test')
        self.viewer.role = 'user'
        db.session.add_all([self.admin, self.viewer])
        portfolios = [NativeProduct(name='fa-portfolio-1'), NativeProduct(name='fa-portfolio-2')]
        db.session.add_all(portfolios)
        db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool)
        self.projects, self.envs = [], []
        for index, name in enumerate(('alpha', 'beta', 'gamma', 'delta')):
            project = NativeProject(name=name, prod_type_id=portfolios[index % 2].id)
            db.session.add(project)
            db.session.flush()
            self.projects.append(project)
            for env_name in ('Development', 'Tag Release'):
                env = NativeEnvironment(name=env_name, product_id=project.id)
                db.session.add(env)
                db.session.flush()
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='t', scan_date=TODAY)
                db.session.add(test)
                db.session.flush()
                self.envs.append((env, test))
        orphan = NativeEnvironment(name='Orphan', product_id=None)       # no project: the instance policy applies
        db.session.add(orphan)
        db.session.flush()
        orphan_test = NativeTest(environment_id=orphan.id, scan_tool_id=tool.id, title='t', scan_date=TODAY)
        db.session.add(orphan_test)
        db.session.flush()
        self.envs.append((orphan, orphan_test))

        for severity, days, enabled in (('Critical', 7, True), ('High', 14, True), ('Medium', 30, False),
                                        ('Low', 60, True)):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=severity).first()
            if row is None:
                row = SLAInstanceConfig(severity=severity, days=days)
                db.session.add(row)
            row.enabled = enabled
        db.session.add_all([
            SLAProductConfig(product_type_id=portfolios[1].id, severity='Low', days=10, enabled=False),
            SLAProductConfig(product_type_id=portfolios[1].id, severity='Critical', days=3, enabled=True),
            SLAProjectConfig(product_id=self.projects[1].id, severity='High', days=5, enabled=False),
            SLAProjectConfig(product_id=self.projects[1].id, severity='Medium', days=5, enabled=True),
            SLAProjectConfig(product_id=self.projects[0].id, severity='Medium', days=5, enabled=True),
        ])
        # Threat intel: KEV with and without a score, a high score without KEV, a low score, and a row that is neither.
        db.session.add_all([
            NativeVulnIntel(cve='CVE-2026-0001', kev_listed=True, epss_score=0.9),
            NativeVulnIntel(cve='CVE-2026-0002', kev_listed=True, epss_score=None),
            NativeVulnIntel(cve='CVE-2026-0003', kev_listed=False, epss_score=0.8),
            NativeVulnIntel(cve='CVE-2026-0004', kev_listed=False, epss_score=0.001),
            NativeVulnIntel(cve='CVE-2026-0005', kev_listed=False, epss_score=None),
        ])
        cves = [None, 'CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0004', 'CVE-2026-0005',
                'CVE-2026-9999', '']
        severities = ['Critical', 'High', 'Medium', 'Low', 'Info', 'high']
        risks = ['urgent', 'needs_action', 'medium', 'low', None]
        n = 0
        for index, (env, test) in enumerate(self.envs):
            for _k in range(10 + index * 3):
                n += 1
                cve = cves[n % len(cves)]
                db.session.add(NativeFinding(
                    test_id=test.id, title=f'finding pkg-{n}', severity=severities[n % 6], cve=cve,
                    # a scanner row without a CVE whose resolved one is a KEV: the effective CVE is the resolved one
                    resolved_cve='CVE-2026-0001' if cve == '' and n % 2 else None,
                    component_name=f'lib{n % 7}', component_version='1.0',
                    date=TODAY - timedelta(days=n),                                 # distinct: a total order
                    priority=None if n % 7 == 0 else n * 3, risk_level=risks[n % 5],
                    under_review=n % 9 == 0, verified=n % 4 != 0,
                    active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                    sla_expiration_date=(TODAY - timedelta(days=1 + n % 5)) if n % 3 != 1
                    else (TODAY + timedelta(days=9))))
            for flag in ('closed', 'fp', 'ra', 'dup'):          # none of these is open
                n += 1
                db.session.add(NativeFinding(
                    test_id=test.id, title=f'{flag}{index} pkg-{n}', severity='High', cve='CVE-2026-0001',
                    date=TODAY - timedelta(days=n), priority=n * 3, risk_level='urgent',
                    active=flag == 'dup', mitigated=datetime(2026, 9, 1) if flag == 'closed' else None,
                    false_p=flag == 'fp', duplicate=flag == 'dup', out_of_scope=False, risk_accepted=flag == 'ra',
                    sla_expiration_date=TODAY - timedelta(days=3)))
        # The viewer maintains alpha and beta: /triage and /my-queue are scoped to those two.
        for project in self.projects[:2]:
            db.session.add(NativeProjectMember(product_id=project.id, user_id=self.viewer.id,
                                               access_level='maintainer'))
        db.session.commit()
        self.admin_id, self.viewer_id = self.admin.id, self.viewer.id
        self.service = self.app.config['DOJO_SERVICE']

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- the page -----------------------------------------------------------------------------------------------------

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    @staticmethod
    def _normal(html):
        text = html.decode('utf-8', 'replace')
        text = re.sub(r'nonce="[^"]*"', 'nonce=""', text)
        text = re.sub(r'<div hidden data-whats-new-src="[^"]*"[^>]*></div>', '', text)       # shown once per session
        text = re.sub(r'<div hidden data-locale-prompt-src="[^"]*"[^>]*></div>', '', text)   # I18N-11: first page of a session
        text = re.sub(r'<div[^>]*data-hint[^>]*></div>', '', text)                          # one-shot hints
        return re.sub(r'(name="csrf_token"[^>]*value=")[^"]*', r'\1', text)

    def _render(self, path, user_id):
        self._login(user_id)
        self.app.config['CACHE'].clear()
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return self._normal(response.data)

    def _old_and_new(self, path, user_id):
        old_page, old_counts = _retired_code()
        with old_page, old_counts:
            old = self._render(path, user_id)
        return old, self._render(path, user_id)

    ADMIN_PATHS = [
        '/findings', '/findings?page=2', '/findings?page=3', '/findings?status=active', '/findings?status=all',
        '/findings?status=all&page=2', '/findings?status=all&page=5', '/findings?breached=true',
        '/findings?breached=true&page=2', '/findings?severity=High', '/findings?severity=Critical&status=all',
        '/findings?q=pkg-1', '/findings?q=pkg-1&page=2', '/findings?q=lib3&status=all', '/findings?exploitable=true',
        '/findings?kev=true', '/findings?kev_only=true', '/findings?high_epss=true', '/findings?high_epss_only=true',
        '/findings?preset=exploitable', '/findings?sort=age', '/findings?sort=age&status=all',
        '/findings?risk_level=urgent', '/findings?risk_level=none&status=all', '/findings?verified=false',
        '/findings?tool=Trivy%20Scan', '/findings?cve=CVE-2026-0001', '/findings?false_p=true',
        '/findings?type=fa-portfolio-2', '/findings?breached=true&type=fa-portfolio-2&status=all',
    ]
    VIEWER_PATHS = [
        '/findings', '/findings?status=all', '/findings?breached=true', '/findings?q=pkg-1&page=2',
        '/triage', '/triage?page=2', '/triage?status=all', '/triage?breached=true', '/triage?exploitable=true',
        '/triage?q=pkg-1', '/triage?sort=age', '/my-queue', '/my-queue?status=all', '/my-queue?breached=true',
        '/my-queue?severity=High&page=2', '/my-queue?kev=true',
    ]

    def test_pages_equal_the_retired_code_for_admin_and_scoped_viewer(self):
        compared = 0
        for user, paths in ((self.admin_id, self.ADMIN_PATHS), (self.viewer_id, self.VIEWER_PATHS)):
            for path in paths:
                old, new = self._old_and_new(path, user)
                self.assertEqual(new, old, f'{user} {path}')
                compared += 1
        self.assertEqual(compared, len(self.ADMIN_PATHS) + len(self.VIEWER_PATHS))

    def test_the_pages_really_show_rows_and_the_scope_really_narrows(self):
        admin_all = self._render('/findings?status=all', self.admin_id)
        self.assertIn('gamma', admin_all)
        viewer_triage = self._render('/triage', self.viewer_id)
        self.assertNotIn('gamma', viewer_triage)
        self.assertNotIn('delta', viewer_triage)
        self.assertIn('alpha', viewer_triage)
        # Page 2 of a 50-row page is a different, non-empty page.
        self.assertNotEqual(self._render('/findings?status=all', self.admin_id),
                            self._render('/findings?status=all&page=2', self.admin_id))
        self.assertIn('pkg-', self._render('/findings?status=all&page=5', self.admin_id))

    # -- numbers and rows without the page --------------------------------------------------------------------------------

    def _filters(self, args, user_id):
        from routes.dashboard import workbench_filters
        args = dict(args)
        scope = args.pop('_scope', 'all')
        with self.app.test_request_context('/findings'):
            return workbench_filters(scope, MultiDict(args), db.session.get(User, user_id))

    CASES = [
        {}, {'status': 'all'}, {'status': 'all', 'sort': 'age'}, {'sort': 'age'}, {'breached': 'true'},
        {'breached': 'true', 'status': 'all'}, {'severity': 'High'}, {'q': 'pkg-1'}, {'q': 'pkg-1', 'status': 'all'},
        {'exploitable': 'true'}, {'kev': 'true'}, {'kev_only': 'true'}, {'high_epss': 'true'},
        {'high_epss_only': 'true'}, {'preset': 'exploitable'}, {'preset': 'sla_breached'}, {'preset': 'needs_triage'},
        {'risk_level': 'none'}, {'cve': 'CVE-2026-0001', 'status': 'all'}, {'tool': 'Trivy Scan'},
        {'type': 'fa-portfolio-2'}, {'type': 'fa-portfolio-1', 'breached': 'true'}, {'false_p': 'true'},
        {'_scope': 'triage'}, {'_scope': 'triage', 'breached': 'true'}, {'_scope': 'my_queue', 'status': 'all'},
        {'_scope': 'my_queue', 'kev': 'true'},
    ]

    def _numbers(self, filters):
        counts = self.service.get_finding_counts(**filters)
        pages = []
        for page in (1, 2, 3):
            rows, total = self.service.get_all_findings(page=page, per_page=50, with_source=False, **filters)
            pages.append((total, [(r['id'], r['title'], r['product_name'], r['tool_name'], r['priority'],
                                   r['kev_listed'], r['epss_score']) for r in rows]))
        with_source, total = self.service.get_all_findings(page=1, per_page=20, **filters)
        pages.append((total, [(r['id'], r['source'], r['no_fix_auto_ra']) for r in with_source]))
        return counts, pages, self.service.count_findings(**filters)

    def test_counts_pages_and_totals_equal_the_retired_code(self):
        seen_nonzero, seen_zero, seen_kev = set(), set(), set()
        for user in (self.admin_id, self.viewer_id):
            for args in self.CASES:
                args = dict(args)
                filters = self._filters(args, user)
                db.session.remove()
                old_page, old_counts = _retired_code()
                with old_page, old_counts:
                    old = self._numbers(filters)
                db.session.remove()
                new = self._numbers(filters)
                self.assertEqual(new, old, f'{user} {args}')
                counts, pages, total = new
                self.assertEqual(counts['total'], total, f'{user} {args}')
                self.assertEqual(counts['total'], pages[0][0], f'{user} {args}')
                (seen_nonzero if total else seen_zero).add(1)
                seen_kev.add(counts['kev'] > 0)
        self.assertTrue(seen_nonzero and seen_zero and seen_kev == {True, False})

    def test_the_numbers_are_not_trivial(self):
        full = self.service.get_finding_counts(**self._filters({'status': 'all'}, self.admin_id))
        for key in ('urgent', 'needs_action', 'medium', 'low', 'no_score', 'kev', 'unreviewed', 'sla_breached'):
            self.assertGreater(full[key], 0, key)
            self.assertLess(full[key], full['total'], key)
        open_only = self.service.get_finding_counts(**self._filters({}, self.admin_id))
        self.assertLess(open_only['total'], full['total'])
        self.assertGreater(open_only['total'], 150)           # more than three pages

    def test_a_page_is_ordered_by_priority_then_date_with_nulls_last(self):
        filters = self._filters({'status': 'all'}, self.admin_id)
        rows, total = self.service.get_all_findings(page=1, per_page=total_rows(self), with_source=False, **filters)
        self.assertEqual(len(rows), total)
        keys = [(r['priority'] is None, -(r['priority'] or 0), -r['date'].toordinal()) for r in rows]
        self.assertEqual(keys, sorted(keys))
        paged = []
        for page in range(1, total // 50 + 2):
            paged += [r['id'] for r in self.service.get_all_findings(page=page, per_page=50, with_source=False,
                                                                      **filters)[0]]
        self.assertEqual(paged, [r['id'] for r in rows])      # the pages are the one list, cut

    # -- SQL ------------------------------------------------------------------------------------------------------------

    def _render_statements(self, path, user_id):
        self._login(user_id)
        self.app.config['CACHE'].clear()
        with sql_counter.statements(db.engine) as seen:
            response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return [' '.join(s.split()) for s in seen]

    def test_statement_bound_for_one_render_and_the_shape_of_the_two_heavy_statements(self):
        # A user who never chose a language gets the locale prompt on the first page of a session and the What's new
        # window on the next one (I18N-11); two renders first leave both session flags set, so only the page is counted.
        self._render_statements('/findings', self.admin_id)
        self._render_statements('/findings', self.admin_id)
        for path in ('/findings?status=all', '/findings', '/findings?breached=true'):
            old_page, old_counts = _retired_code()
            with old_page, old_counts:
                old = self._render_statements(path, self.admin_id)
            flat = self._render_statements(path, self.admin_id)
            # One more statement at most: the page's ids, then its rows.
            self.assertLessEqual(len(flat), len(old) + 1, path)
            self.assertLessEqual(len(flat), 24, f'statement count of one {path} render (cache cleared)')
        flat = self._render_statements('/findings?status=all', self.admin_id)
        counts = [s for s in flat if s.startswith('SELECT count(n_finding.id) AS total')]
        self.assertEqual(len(counts), 1)
        # The KEV count reads the KEV-listed rows, not the whole intel table.
        self.assertIn('kev_cves', counts[0])
        self.assertNotRegex(counts[0], r'LEFT OUTER JOIN n_vuln_intel ON')
        # The page is chosen on ids alone: no eager join and no wide row in the ordered, limited statement.
        ordered = [s for s in flat if 'ORDER BY n_finding.priority DESC NULLS LAST' in s and 'LIMIT' in s]
        self.assertEqual(len(ordered), 1)
        self.assertTrue(ordered[0].startswith('SELECT n_finding.id AS n_finding_id FROM n_finding'), ordered[0][:120])
        self.assertNotIn('JOIN', ordered[0])

    def test_scoped_counts_join_the_test_and_environment_once(self):
        filters = self._filters({'_scope': 'triage'}, self.viewer_id)
        with sql_counter.statements(db.engine) as seen:
            self.service.get_finding_counts(**filters)
        statement = next(' '.join(s.split()) for s in seen if s.lstrip().startswith('SELECT count(n_finding.id)'))
        self.assertEqual(len(re.findall(r'JOIN n_test', statement)), 1, statement)
        self.assertEqual(len(re.findall(r'JOIN n_environment', statement)), 1, statement)


def total_rows(case):
    return case.service.count_findings(**case._filters({'status': 'all'}, case.admin_id))


if __name__ == '__main__':
    unittest.main()
