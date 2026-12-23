"""RPT-08 part 2: the project and portfolio report's collector (`services/scan_report_portfolio.py`) and the split of
`collect` into `collect_rows` / `enrich_rows` (`services/scan_report_service.py`).

PostgreSQL (`pg_support`), the real models. What is checked: the environments are found through
`NativeEnvironment.product_id` (an environment only the old engagement level knows is invisible), an environment with
no scan run is listed, the explicit risk ranking, the findings the document names (KEV first, per-environment and total
caps), the minimum severity and environment type, the refusals (`PORTFOLIO_MAX_ENVIRONMENTS`, `PORTFOLIO_MAX_ROWS`),
the scope frozen at request time, the revision numbering, the dispatch (`collect_for`, `scope_for_report`), that the
OWASP totals equal the finding counts and the snapshot hash does not depend on order, and the golden test: an
environment report's `collect` output and hash are what the code before the split produced. The last class measures 40
environments of 500 light rows.
"""
import datetime as dt
import gc
import os
import resource
import sys
import time
import tracemalloc
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402
from tests.test_rpt_01_scan_report_service import _Base as EnvironmentReportBase  # noqa: E402

#: `collect` as it was before the split into `collect_rows` / `enrich_rows` (next-train-085 453ffcbc), verbatim. It runs
#: against the service module's own helpers, so the golden test pins the structure of `collect`, not the helpers.
#: (2026-10-22: its streams line follows the one-stream-per-scan-stream change, `_collapse_streams`, schema 5.)
#: (2026-10-23, AUD-01: the `scope_statement` line before `document`, schema 6.)
FROZEN_COLLECT = r'''
def collect(scope, session=None):
    """Everything the report prints, as one JSON-safe dict that does not depend on the language.

    Raises `ScopeTooLarge` above `SCAN_REPORT_MAX_ROWS` (the scope may have grown since the request) and `NoScanRun`
    when a run scope has no run. `data['document']` (number, revision, requester, time) is the only part that is
    not scope data; `snapshot_hash` leaves it out, so the same scope gives the same hash whenever it is read.
    """
    from services.advisory_identity import effective_cve
    from services.fortify_filter_service import _category as fortify_category
    from services.fortify_filter_service import fortify_instance_id, is_fortify_tool
    from utils.helpers import get_app_version

    s = session if session is not None else db.session
    opts = scope.options
    with s.no_autoflush:
        streams = _streams(s, scope)
        if scope.mode != RUN_CURRENT and not streams:
            raise NoScanRun(N_('No scan run was found for this scope.'))
        ids_query = _finding_ids_query(s, scope, streams)
        ids = [row[0] for row in ids_query.order_by(NativeFinding.id).all()]
        if len(ids) > SCAN_REPORT_MAX_ROWS:
            raise ScopeTooLarge(N_('The report would list %(rows)d findings and the limit is %(limit)d. Narrow the '
                                   'scope: one scanner, a single run, fewer states or a higher minimum severity.'),
                                rows=len(ids), limit=SCAN_REPORT_MAX_ROWS)

        findings = []
        for part in _chunks(ids):
            findings += (s.query(NativeFinding).options(load_only(*[getattr(NativeFinding, c) for c in _LIGHT]))
                         .filter(NativeFinding.id.in_(part)).all())
        test_ids = {f.test_id for f in findings}
        tests = {t.id: t for t in s.query(NativeTest).filter(NativeTest.id.in_(test_ids or [-1])).all()}
        tool_names = {f.id: (tests[f.test_id].scan_tool.name if tests[f.test_id].scan_tool else None)
                      for f in findings}
        intel = _intel_map(s, findings)
        accepted_ids = [f.id for f in findings if f.risk_accepted and not f.false_p]
        accepted = _risk_acceptances(s, accepted_ids)
        dismissed = _false_positives(s, [f.id for f in findings if f.false_p])
        fortify_ids = [f.id for f in findings if is_fortify_tool(tool_names[f.id])]
        fortify = _fortify_details(s, fortify_ids, tool_names)

        rows = []
        for f in findings:
            state = _state_of(f)
            if state is None:
                continue
            cve = (effective_cve(f) or '').strip() or None
            epss, kev = intel.get((cve or '').upper(), (None, False))
            tool = tool_names[f.id]
            detail = fortify.get(f.id)
            category = None
            if is_fortify_tool(tool):
                category = fortify_category(f)
            uri = ((f.dast_evidence or {}).get('uri') if isinstance(f.dast_evidence, dict) else None)
            tags = [t for t in (f.tags or []) if isinstance(t, str)]
            owasp, owasp_source = owasp_2025_codes(tags, f.cwe)
            row_compliance = (map_finding(owasp=owasp, tags=tags, cve=cve, state=state, severity=f.severity, kev=kev)
                              if opts.get('compliance') else None)
            rows.append({
                'id': f.id, 'title': f.title, 'category': category, 'severity': f.severity, 'state': state,
                'tool': tool, 'location': _location(f, uri), 'line': f.line,
                'component': f.component_name, 'component_version': f.component_version,
                'cwe': _cwe_label(f.cwe), 'cve': cve, 'cvss': f.cvssv3_score, 'kev': kev, 'epss': epss,
                'priority': f.priority, 'risk_level': f.risk_level,
                'first_seen': _iso(f.date or (f.created.date() if f.created else None)),
                'closed_on': _iso(f.mitigated.date()) if f.mitigated else None,
                'tags': tags[:30],
                'owasp_2025': owasp, 'owasp_2025_source': owasp_source, 'owasp_api': _owasp_api_codes(tags),
                'scanner_id': fortify_instance_id(tool, f.unique_id_from_tool),
                'fortify': ({'folder': detail['priority'], 'source': detail['source'],
                             'impact': detail['impact'], 'likelihood': detail['likelihood']}
                            if detail else None),
                'fortify_note': bool(is_fortify_tool(tool) and (detail is None or detail['source'] != 'priority_order'
                                                                or detail['priority'] != f.severity)),
                'risk_acceptance': accepted.get(f.id) if state == 'risk_accepted' else None,
                'false_positive': dismissed.get(f.id) if state == 'false_positive' else None,
            })
            if row_compliance is not None:
                rows[-1]['compliance'] = row_compliance
        rows.sort(key=_sort_key)
        import_ids = [i.id for _t, i in streams if i is not None]
        counts = _counts(rows)
        counts['new_in_run'] = _new_in_run(s, scope, import_ids, rows)
        counts['new_runs'] = len(import_ids)

        detailed = []
        if opts['detail']:
            detailed = [r['id'] for r in rows[:SCAN_REPORT_MAX_DETAILED]]
            texts = {}
            for part in _chunks(detailed):
                for fid, description, mitigation, refs in (
                        s.query(NativeFinding.id, NativeFinding.description, NativeFinding.mitigation,
                                NativeFinding.refs).filter(NativeFinding.id.in_(part)).all()):
                    links = [u for u in re.split(r'[\s,]+', refs or '') if _HTTP_URL.match(u)]
                    texts[fid] = {'description': _segments(description, _DESCRIPTION_MAX),
                                  'recommendation': _segments(mitigation, _MITIGATION_MAX),
                                  'references': [u[:_REFERENCE_MAX] for u in links[:_REFERENCES_MAX]]}
            for r in rows:
                if r['id'] in texts:
                    r['text'] = texts[r['id']]

        dates = _scan_dates(s, import_ids)
        manual = _manual_scan_info(s, import_ids)
        stream_rows = [_stream_row(t, i, dates, manual, opts['appendix_b'], info)
                       for t, i, info in _collapse_streams(streams, scope)]
        scan_dates = sorted(r['scan_date'] for r in stream_rows if r['scan_date'])

        env = scope.environment
        data = {
            'schema': SNAPSHOT_SCHEMA,
            'scope': {
                'product': scope.project.product.name if scope.project.product else None,
                'project': scope.project.name,
                'environment': env.name, 'environment_type': env.type, 'environment_id': env.id,
                'scm_uri': env.source_code_management_uri,
                'scanner': scope.scan_tool.name if scope.scan_tool else None,
                'mode': scope.mode,
                'scan_date_from': scan_dates[0] if scan_dates else None,
                'scan_date_to': scan_dates[-1] if scan_dates else None,
            },
            'options': {k: opts[k] for k in ('run', 'states', 'min_severity', 'detail', 'appendix_b', 'group_by',
                                             'compliance', 'regulatory_context')},
            'streams': stream_rows,
            'counts': counts,
            'categories': _category_section(rows),
            'owasp': _owasp_section(rows),
            'standards': _standards(rows),
            'findings': rows,
            'detailed': {'shown': len(detailed), 'total': len(rows)} if opts['detail'] else None,
        }
        if opts.get('compliance'):
            data['compliance'] = _compliance_section(rows, opts)
        data['scope_statement'] = scan_report_audit.collect_scope_statement(s, [env], {env.id: stream_rows})
        data['document'] = _document(scope, get_app_version())
    return data
'''


def frozen_collect():
    from services import scan_report_service as svc
    namespace = dict(vars(svc))
    exec(compile(FROZEN_COLLECT, 'frozen_collect', 'exec'), namespace)
    return namespace['collect']


def without_document(data):
    return {k: v for k, v in data.items() if k != 'document'}


class GoldenTestCase(EnvironmentReportBase):
    """The environment report is unchanged by the split: same data, same snapshot hash."""

    def check(self, scope):
        from services import scan_report_service as svc
        before = frozen_collect()(scope)
        after = svc.collect(scope)
        self.assertEqual(without_document(after), without_document(before))
        self.assertEqual(svc.snapshot_hash(after), svc.snapshot_hash(before))
        self.assertEqual(without_document(svc.collect_for(scope)), without_document(before))
        return after

    def test_the_default_report_of_a_fortify_stream(self):
        data = self.check(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'}))
        # Not a vacuous comparison: what enrichment adds is in it.
        self.assertTrue(any(f['risk_acceptance'] for f in data['findings']))
        self.assertTrue(any(f['false_positive'] for f in data['findings']))
        self.assertTrue(any(f['fortify'] for f in data['findings']))
        self.assertTrue(any('text' in f for f in data['findings']))
        self.assertIsNotNone(data['counts']['fortify_folders'])

    def test_the_current_state_of_every_scanner_without_the_detail_section(self):
        self.check(self.scope(options={'run': 'current', 'min_severity': 'Info', 'detail': False}))

    def test_one_chosen_run_with_the_compliance_appendix(self):
        self.check(self.scope(test_import=self.old_import,
                              options={'compliance': True, 'regulatory_context': True, 'min_severity': 'Info'}))

    def test_another_scanner_with_every_state_grouped_by_category(self):
        self.check(self.scope(scan_tool=self.trivy, options={
            'states': ['open', 'fixed', 'risk_accepted', 'false_positive', 'out_of_scope'], 'min_severity': 'Info',
            'group_by': 'owasp2025', 'appendix_b': True}))

    def test_a_scope_without_a_run_still_refuses(self):
        from models.native import NativeEnvironment
        from services import scan_report_service as svc
        bare = NativeEnvironment(name='Bare', product_id=self.project.id)
        self.db.session.add(bare)
        self.db.session.flush()
        with self.assertRaises(svc.NoScanRun):
            svc.collect(svc.resolve_scope(bare))
        with self.assertRaises(svc.NoScanRun):
            frozen_collect()(svc.resolve_scope(bare))

    def test_the_two_halves_make_the_rows_of_collect(self):
        from services import scan_report_service as svc
        scope = self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'})
        s = self.db.session
        streams, rows = svc.collect_rows(scope, s, light=False)
        self.assertEqual([i.id for _t, i in streams], [self.new_import.id])
        for row in rows:
            self.assertIsNone(row['risk_acceptance'])
            self.assertIsNone(row['false_positive'])
            self.assertIsNone(row['fortify'])
        detailed = svc.enrich_rows(s, rows, texts=True)
        self.assertEqual(rows, svc.collect(scope)['findings'])
        self.assertEqual(len(detailed), len(rows))

    def test_a_light_row_has_no_enrichment_keys_and_enrichment_adds_them(self):
        from services import scan_report_service as svc
        scope = self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'})
        s = self.db.session
        _streams, rows = svc.collect_rows(scope, s, light=True)
        for key in ('fortify', 'fortify_note', 'risk_acceptance', 'false_positive'):
            self.assertTrue(all(key not in row for row in rows), key)
        counts = svc._counts(rows)           # counts a light row too
        self.assertEqual(counts['total'], len(rows))
        svc.enrich_rows(s, rows)
        by_title = {r['title']: r for r in rows}
        self.assertEqual(by_title['CWE-259: Hardcoded Password']['risk_acceptance']['approved_by'], 'Mehmet Öztürk')
        self.assertIn('constant', by_title['CWE-566: Access Control']['false_positive']['justification'][0])
        self.assertTrue(all('text' not in r for r in rows))

    def test_the_cap_of_collect_rows_is_the_callers(self):
        from services import scan_report_service as svc
        scope = self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'})
        with self.assertRaises(svc.ScopeTooLarge):
            svc.collect_rows(scope, self.db.session, max_rows=2)
        _streams, rows = svc.collect_rows(scope, self.db.session, max_rows=100)
        self.assertTrue(rows)


class _Portfolio(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.world()

    # -- data ----------------------------------------------------------------

    def make_environment(self, project, name, kind='ci_cd', findings=(), scan=True, product_id=True):
        """An environment with one scanner stream and one run that saw `findings` (title, severity, kwargs), or with no
        stream at all when `scan` is False."""
        from models.native import NativeEnvironment, NativeFinding, NativeFindingObservation, NativeTest, NativeTestImport
        s = self.db.session
        env = NativeEnvironment(name=name, type=kind, product_id=project.id if product_id else None)
        s.add(env)
        s.flush()
        if not scan:
            return env
        test = NativeTest(environment_id=env.id, scan_tool_id=self.trivy.id, title='Trivy Scan',
                          scan_date=dt.date(2026, 9, 1))
        s.add(test)
        s.flush()
        run = NativeTestImport(test_id=test.id, created=dt.datetime(2026, 9, 1, 8, 0), status='ok',
                               scan_metadata={'tool_version': '0.58.1'})
        s.add(run)
        s.flush()
        for title, severity, kw in findings:
            kw = dict(kw)
            row = NativeFinding(test_id=test.id, title=title, severity=severity, active=kw.pop('active', True),
                                date=dt.date(2026, 9, 1), created=dt.datetime(2026, 9, 1, 8, 0), **kw)
            s.add(row)
            s.flush()
            s.add(NativeFindingObservation(test_import_id=run.id, finding_id=row.id, test_id=test.id,
                                           environment_id=env.id, scan_tool_id=self.trivy.id,
                                           outcome='seen_unchanged', scan_date=dt.date(2026, 9, 1)))
        s.flush()
        return env

    def world(self):
        """Portfolio `Atlas` with three projects:
        * `alpha`: `Plain High` (one open High), `Kev High` (one open High on a KEV CVE), `Quiet` (one Low, below the
          default minimum), and `Not scanned` (no stream at all);
        * `beta`: `Critical Env` (open Critical and High), `pentest` env (type pentest, one Medium), `b-env` and
          `a-env` (identical: one Medium each);
        * `gamma`: `Fixed Env` (a fixed finding and a risk-accepted one).
        Beside them: an environment of `alpha` that only the old engagement level links (`product_id` NULL), and a
        project of another portfolio."""
        from models.dashboard import User
        from models.native import (NativeAppUser, NativeEngagement, NativeProduct, NativeProject, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding, NativeScanTool, NativeVulnIntel)
        s = self.db.session
        self.portfolio = NativeProduct(name='Atlas')
        self.other_portfolio = NativeProduct(name='Elsewhere')
        s.add_all([self.portfolio, self.other_portfolio])
        s.flush()
        self.alpha, self.beta, self.gamma = (NativeProject(name=n, prod_type_id=self.portfolio.id)
                                             for n in ('alpha', 'beta', 'gamma'))
        self.decoy = NativeProject(name='decoy', prod_type_id=self.other_portfolio.id)
        s.add_all([self.alpha, self.beta, self.gamma, self.decoy])
        s.flush()
        self.trivy = NativeScanTool(name='Trivy Scan', category='sca')
        s.add(self.trivy)
        s.add_all([NativeVulnIntel(cve='CVE-2024-1111', epss_score=0.5, kev_listed=True),
                   NativeVulnIntel(cve='CVE-2024-2222', epss_score=0.01, kev_listed=False)])
        s.flush()
        self.plain = self.make_environment(self.alpha, 'Plain High', findings=[
            ('plain high', 'High', {'cve': 'CVE-2024-2222', 'tags': ['OWASP-A06:2025']})])
        self.kev = self.make_environment(self.alpha, 'Zz Kev High', findings=[
            ('kev high', 'High', {'cve': 'CVE-2024-1111', 'tags': ['OWASP-A06:2025']})])
        self.quiet = self.make_environment(self.alpha, 'Quiet', findings=[('only low', 'Low', {})])
        self.unscanned = self.make_environment(self.alpha, 'Not scanned', scan=False)
        self.critical = self.make_environment(self.beta, 'Critical Env', findings=[
            ('crit one', 'Critical', {'tags': ['OWASP-A05:2025']}), ('crit high', 'High', {})])
        self.pentest = self.make_environment(self.beta, 'Pen', kind='pentest', findings=[('pen medium', 'Medium', {})])
        self.b_env = self.make_environment(self.beta, 'b-env', findings=[('same medium b', 'Medium', {})])
        self.a_env = self.make_environment(self.beta, 'a-env', findings=[('same medium a', 'Medium', {})])
        self.fixed = self.make_environment(self.gamma, 'Fixed Env', findings=[
            ('was high', 'High', {'active': False, 'mitigated': dt.datetime(2026, 9, 1, 9, 0)}),
            ('accepted medium', 'Medium', {'active': False, 'risk_accepted': True})])
        self.engagement_only = self.make_environment(self.alpha, 'Old engagement', product_id=False,
                                                     findings=[('invisible', 'Critical', {})])
        engagement = NativeEngagement(name='old', product_id=self.alpha.id)
        s.add(engagement)
        s.flush()
        self.engagement_only.project_id = engagement.id
        self.elsewhere = self.make_environment(self.decoy, 'Elsewhere Env', findings=[('elsewhere', 'Critical', {})])
        approver = NativeAppUser(username='mehmet', first_name='Mehmet', last_name='Öztürk', email='m@example.com')
        s.add(approver)
        s.flush()
        ra = NativeRiskAcceptance(name='RA-1', status='approved', approved_by_id=approver.id, origin='human',
                                  approved_at=dt.datetime(2026, 9, 2, 10, 0), expiration_date=dt.date(2027, 3, 1))
        s.add(ra)
        s.flush()
        from models.native import NativeFinding
        accepted = NativeFinding.query.filter_by(title='accepted medium').one()
        s.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=accepted.id))
        user = User(id='u-req', name='Zeynep Kaya', email='zeynep@example.com')
        user.role = 'sec_admin'
        s.add(user)
        s.commit()
        self.user = s.get(User, 'u-req')

    def scope(self, root=None, kind='portfolio', **options):
        from services import scan_report_portfolio as pf
        return pf.resolve_portfolio_scope(root or self.portfolio, kind, options)

    def names(self, scope_or_data):
        envs = getattr(scope_or_data, 'environments', None)
        if envs is not None:
            return [e.name for e in envs]
        return [e['name'] for e in scope_or_data['environments']]


class ScopeTestCase(_Portfolio):

    def test_the_environments_come_from_product_id_not_the_engagement_level(self):
        scope = self.scope()
        self.assertEqual(sorted(self.names(scope)), sorted(['Plain High', 'Zz Kev High', 'Quiet', 'Not scanned',
                                                            'Critical Env', 'Pen', 'b-env', 'a-env', 'Fixed Env']))
        self.assertNotIn('Old engagement', self.names(scope))
        self.assertNotIn('Elsewhere Env', self.names(scope))
        self.assertEqual([p['name'] for p in scope.projects], ['alpha', 'beta', 'gamma'])
        self.assertEqual(self.engagement_only.product_id, None)
        self.assertIsNotNone(self.engagement_only.project_id)

    def test_a_project_report_covers_that_project_only(self):
        scope = self.scope(self.beta, 'project')
        self.assertEqual(sorted(self.names(scope)), ['Critical Env', 'Pen', 'a-env', 'b-env'])
        self.assertEqual([p['id'] for p in scope.projects], [self.beta.id])
        data = self.collect(scope)
        self.assertEqual((data['kind'], data['scope']['project'], data['scope']['product']),
                         ('project', 'beta', 'Atlas'))

    def test_the_environment_type_filter(self):
        self.assertEqual(self.names(self.scope(environment_type='pentest')), ['Pen'])
        scope = self.scope(environment_type='ci_cd')
        self.assertNotIn('Pen', self.names(scope))
        from services import scan_report_service as svc
        with self.assertRaises(svc.ScanReportError):
            self.scope(environment_type='staging')

    def test_a_scope_without_an_environment_is_refused(self):
        from services import scan_report_portfolio as pf
        with self.assertRaises(pf.NoEnvironments):
            self.scope(self.other_portfolio, environment_type='pentest')
        from models.native import NativeProduct
        empty = NativeProduct(name='Empty')
        self.db.session.add(empty)
        self.db.session.flush()
        with self.assertRaises(pf.NoEnvironments):
            self.scope(empty)

    def test_more_environments_than_the_cap_are_refused(self):
        from services import scan_report_portfolio as pf
        with patch.object(pf, 'PORTFOLIO_MAX_ENVIRONMENTS', 5):
            with self.assertRaises(pf.TooManyEnvironments) as caught:
                self.scope()
        self.assertEqual(caught.exception.params, {'count': 9, 'limit': 5})
        self.assertEqual(pf.PORTFOLIO_MAX_ENVIRONMENTS, 40)

    def test_the_options_default_to_a_summary_document(self):
        from services import scan_report_portfolio as pf
        from services import scan_report_service as svc
        opts = pf.normalize_portfolio_options({})
        self.assertEqual((opts['min_severity'], opts['detail'], opts['run'], opts['environment_type']),
                         ('Medium', False, 'latest', 'all'))
        self.assertFalse(opts['compliance'])
        self.assertEqual(pf.normalize_portfolio_options({'min_severity': 'Low'})['min_severity'], 'Low')
        self.assertTrue(pf.normalize_portfolio_options({'detail': True})['detail'])
        self.assertEqual(pf.normalize_portfolio_options({'run': 'current'})['run'], 'current')
        with self.assertRaises(svc.ScanReportError):
            pf.normalize_portfolio_options({'run': 'import'})
        self.assertEqual(pf.PORTFOLIO_DEFAULT_MIN_SEVERITY, 'Medium')

    def collect(self, scope):
        from services import scan_report_service as svc
        return svc.collect_for(scope)


class CollectTestCase(_Portfolio):

    def collect(self, scope=None, **options):
        from services import scan_report_service as svc
        return svc.collect_for(scope or self.scope(**options))

    def test_an_environment_with_no_scan_run_is_listed(self):
        data = self.collect()
        by_name = {e['name']: e for e in data['environments']}
        silent = by_name['Not scanned']
        self.assertTrue(silent['no_run'])
        self.assertEqual((silent['counts']['total'], silent['risk'], silent['streams']), (0, 'none', []))
        self.assertFalse(by_name['Plain High']['no_run'])
        self.assertEqual(data['scope']['environment_count'], 9)
        self.assertEqual(data['scope']['scanned_count'], 8)

    def test_the_run_scope_holds_what_the_latest_run_saw(self):
        data = self.collect()
        fixed = next(e for e in data['environments'] if e['name'] == 'Fixed Env')
        # Medium and above by default: the fixed High and the accepted Medium, in the states they are in.
        self.assertEqual(fixed['counts']['by_state'], {'open': 0, 'fixed': 1, 'risk_accepted': 1, 'false_positive': 0,
                                                       'out_of_scope': 0})
        self.assertEqual(fixed['ra_first_end'], '2027-03-01')
        self.assertEqual(data['summary']['ra_first_end'], '2027-03-01')
        quiet = next(e for e in data['environments'] if e['name'] == 'Quiet')
        self.assertEqual(quiet['counts']['total'], 0)           # a Low finding is below the default minimum
        self.assertEqual(self.collect(min_severity='Low')['counts']['total'],
                         data['counts']['total'] + 1)

    def test_the_ranking_rule(self):
        data = self.collect()
        order = [e['name'] for e in data['environments']]
        self.assertEqual(order[:2], ['Critical Env', 'Zz Kev High'])         # open Critical first, then the KEV one
        self.assertEqual(order[2], 'Plain High')                            # High + no KEV, before any Medium
        self.assertEqual(order[3:5], ['a-env', 'b-env'])                    # a tie of everything is decided by name
        self.assertEqual([e['rank'] for e in data['environments']], list(range(1, 10)))
        by_name = {e['name']: e for e in data['environments']}
        self.assertEqual((by_name['Critical Env']['risk'], by_name['Zz Kev High']['risk'],
                          by_name['a-env']['risk']), ('critical', 'high', 'medium'))
        # The KEV High goes before the plain High although its name sorts after it.
        self.assertLess(by_name['Zz Kev High']['rank'], by_name['Plain High']['rank'])

    def test_rank_key_is_a_rule_of_counts(self):
        from services import scan_report_portfolio as pf
        from services import scan_report_service as svc
        base = svc._counts([])
        high = svc._counts([{'severity': 'High', 'state': 'open', 'kev': False, 'fortify': None, 'tool': None}])
        record = lambda counts, risk, name, priority=0: {'counts': counts, 'risk': risk, 'name': name, 'project': 'p',  # noqa: E731
                                                          'id': 1, 'priority_sum': priority}
        self.assertLess(pf.rank_key(record(high, 'high', 'z')), pf.rank_key(record(base, 'medium', 'a')))
        self.assertLess(pf.rank_key(record(high, 'high', 'z', priority=500)),
                        pf.rank_key(record(high, 'high', 'a', priority=100)))
        self.assertLess(pf.rank_key(record(high, 'high', 'a')), pf.rank_key(record(high, 'high', 'b')))

    def test_the_findings_the_document_names(self):
        data = self.collect()
        titles = [f['title'] for f in data['findings']]
        self.assertEqual(titles[0], 'kev high')                       # KEV first, although a Critical exists
        self.assertEqual(titles[1], 'crit one')
        self.assertEqual({f['state'] for f in data['findings']}, {'open'})
        by_title = {f['title']: f for f in data['findings']}
        self.assertEqual((by_title['kev high']['environment'], by_title['kev high']['project']),
                         ('Zz Kev High', 'alpha'))
        self.assertNotIn('only low', titles)
        self.assertNotIn('invisible', titles)
        self.assertNotIn('elsewhere', titles)
        self.assertEqual(len(titles), len(set(titles)))

    def test_a_row_the_document_names_is_enriched_but_the_rest_are_not_kept(self):
        data = self.collect()
        self.assertTrue(all(key in f for f in data['findings']
                            for key in ('fortify', 'risk_acceptance', 'false_positive')))
        self.assertTrue(all('text' not in f for f in data['findings']))
        self.assertIsNone(data['detailed'])
        detailed = self.collect(detail=True)
        self.assertEqual(detailed['detailed'], {'shown': len(detailed['findings']),
                                                'total': len(detailed['findings'])})
        self.assertTrue(all('text' in f for f in detailed['findings']))

    def test_the_caps_on_the_named_findings(self):
        from services import scan_report_portfolio as pf
        many = self.make_environment(self.gamma, 'Many', findings=[(f'many {n:02d}', 'Medium', {}) for n in range(14)])
        self.db.session.commit()
        data = self.collect()
        per_env = [f for f in data['findings'] if f['environment_id'] == many.id]
        self.assertEqual(len(per_env), pf.PORTFOLIO_TOP_PER_ENVIRONMENT)
        self.assertEqual(pf.PORTFOLIO_TOP_PER_ENVIRONMENT, 10)
        # The environment's counts still say how many there are.
        record = next(e for e in data['environments'] if e['id'] == many.id)
        self.assertEqual(record['counts']['by_state']['open'], 14)
        with patch.object(pf, 'PORTFOLIO_TOP_FINDINGS', 4):
            capped = self.collect()
        self.assertEqual(len(capped['findings']), 4)
        self.assertEqual([f['title'] for f in capped['findings']][:2], ['kev high', 'crit one'])
        self.assertEqual(pf.PORTFOLIO_TOP_FINDINGS, 50)

    def test_a_kev_finding_beats_a_more_severe_one_inside_an_environment_too(self):
        from services import scan_report_portfolio as pf
        env = self.make_environment(self.gamma, 'Mixed', findings=[
            ('a critical', 'Critical', {}), ('a kev medium', 'Medium', {'cve': 'CVE-2024-1111'})])
        self.db.session.commit()
        with patch.object(pf, 'PORTFOLIO_TOP_PER_ENVIRONMENT', 1):
            data = self.collect()
        mine = [f['title'] for f in data['findings'] if f['environment_id'] == env.id]
        self.assertEqual(mine, ['a kev medium'])

    def test_the_environment_type_reaches_the_data(self):
        data = self.collect(environment_type='pentest')
        self.assertEqual(self.names(data), ['Pen'])
        self.assertEqual(data['options']['environment_type'], 'pentest')
        self.assertEqual([f['title'] for f in data['findings']], ['pen medium'])

    def test_the_current_state_option(self):
        from models.native import NativeFinding
        # A finding that no run saw but the environment holds: only the current state has it.
        env = self.plain
        test = env.tests[0]
        self.db.session.add(NativeFinding(test_id=test.id, title='unobserved', severity='High', active=True,
                                          date=dt.date(2026, 9, 2), created=dt.datetime(2026, 9, 2)))
        self.db.session.commit()
        latest = self.collect()
        current = self.collect(run='current')
        self.assertNotIn('unobserved', [f['title'] for f in latest['findings']])
        self.assertIn('unobserved', [f['title'] for f in current['findings']])
        self.assertEqual(current['scope']['mode'], 'current')
        self.assertTrue(next(e for e in current['environments'] if e['name'] == 'Not scanned')['no_run'])

    def test_the_owasp_totals_equal_the_finding_counts(self):
        data = self.collect(min_severity='Info')
        owasp = data['owasp']
        self.assertEqual(sum(c['count'] for c in owasp['categories']), data['counts']['total'])
        self.assertEqual(sum(c['open_count'] for c in owasp['categories']), data['counts']['by_state']['open'])
        self.assertEqual(sum(owasp['sources'].values()), data['counts']['total'])
        self.assertEqual(sum(e['counts']['total'] for e in data['environments']), data['counts']['total'])
        a06 = next(c for c in owasp['categories'] if c['code'] == 'A06')
        self.assertEqual((a06['open']['High'], a06['count']), (2, 2))
        self.assertEqual(sorted(owasp['worst_environments']['A06']), sorted([self.plain.id, self.kev.id]))
        self.assertEqual(owasp['worst_environments']['A06'][0], self.kev.id)     # equal counts: the better-ranked first
        rows = {item['environment_id']: item['rows'] for item in owasp['environments']}
        self.assertEqual([r['code'] for r in rows[self.kev.id]], ['A06'])
        for record in data['environments']:
            self.assertNotIn('owasp_rows', record)

    def test_the_totals_add_the_environments_up(self):
        data = self.collect()
        counts = data['counts']
        self.assertEqual(counts['by_state']['open'], 7)
        self.assertEqual(data['summary']['open_critical'], 1)
        self.assertEqual(data['summary']['open_high'], 3)
        self.assertEqual(data['summary']['kev_open'], 1)
        self.assertEqual(counts['kev_open'], 1)
        self.assertEqual(data['summary']['risk'], 'critical')
        self.assertEqual(data['summary']['risk_accepted'], 1)
        self.assertEqual(data['scope']['scan_date_from'], '2026-09-01')

    def test_the_streams_are_light(self):
        data = self.collect()
        stream = next(e for e in data['environments'] if e['name'] == 'Plain High')['streams'][0]
        self.assertEqual((stream['tool'], stream['tool_version'], stream['scan_date']),
                         ('Trivy Scan', '0.58.1', '2026-09-01'))
        self.assertTrue(stream['scan_recorded'])
        self.assertNotIn('import', stream)

    def test_the_snapshot_hash_does_not_depend_on_order_and_ignores_the_document(self):
        from services import scan_report_service as svc
        data = self.collect()
        digest = svc.snapshot_hash(data)
        shuffled = dict(data)
        shuffled['findings'] = list(reversed(data['findings']))
        self.assertEqual(svc.snapshot_hash(shuffled), digest)
        again = self.collect()
        self.assertEqual(svc.snapshot_hash(again), digest)
        self.assertNotEqual(data['document']['generated_at'], None)
        stored = svc.canonical_snapshot(data, with_document=True)
        self.assertIn(b'"kind":"portfolio"', stored)

    def test_a_row_total_over_the_cap_is_refused_at_collection(self):
        from services import scan_report_portfolio as pf
        scope = self.scope()
        with patch.object(pf, 'PORTFOLIO_MAX_ROWS', 3):
            with self.assertRaises(pf.PortfolioTooLarge):
                self.collect(scope)
        self.assertEqual(pf.PORTFOLIO_MAX_ROWS, 20000)

    def test_an_empty_portfolio_still_makes_a_document(self):
        from models.native import NativeProduct, NativeProject
        s = self.db.session
        quiet = NativeProduct(name='Quiet portfolio')
        s.add(quiet)
        s.flush()
        project = NativeProject(name='quiet-project', prod_type_id=quiet.id)
        s.add(project)
        s.flush()
        self.make_environment(project, 'Clean', findings=[])
        self.make_environment(project, 'Never', scan=False)
        s.commit()
        data = self.collect(self.scope(quiet))
        self.assertEqual((data['counts']['total'], data['findings'], data['summary']['risk']), (0, [], 'none'))
        from services import scan_report_portfolio as pf
        self.assertEqual([i['kind'] for i in pf.portfolio_recommendations(data)], ['no_run', 'clean'])

    def test_the_recommendations_come_from_the_data(self):
        from services import scan_report_portfolio as pf
        data = self.collect()
        items = pf.portfolio_recommendations(data)
        kinds = [i['kind'] for i in items]
        self.assertEqual(kinds[:4], ['riskiest', 'critical', 'kev', 'no_run'])
        riskiest = items[0]['environments']
        self.assertEqual([e['name'] for e in riskiest], ['Critical Env', 'Zz Kev High', 'Plain High'])
        self.assertEqual(items[1]['groups'], [{'label': 'crit one', 'n': 1}])
        self.assertEqual(items[3]['n'], 1)
        self.assertIn('owasp', kinds)
        self.assertLessEqual(len(items), pf._RECOMMENDATIONS_MAX)


class RequestTestCase(_Portfolio):

    def enqueue(self, scope=None, options=None, **kw):
        from services import scan_report_service as svc
        return svc.enqueue(scope or self.scope(**kw), options, self.user)

    def test_a_portfolio_request_row(self):
        from models.dashboard import AuditLog
        from models.native import NativeScanReport
        report = self.enqueue(language='tr', classification='Gizli')
        row = self.db.session.get(NativeScanReport, report.id)
        self.assertEqual((row.kind, row.status, row.revision), ('portfolio', 'queued', 1))
        self.assertEqual((row.environment_id, row.project_id, row.product_type_id, row.scan_tool_id),
                         (None, None, self.portfolio.id, None))
        self.assertEqual((row.language, row.classification, row.requested_by_id), ('tr', 'Gizli', 'u-req'))
        self.assertRegex(row.report_no, r'^SR-\d{4}-\d{6}$')
        self.assertEqual((row.options['min_severity'], row.options['detail']), ('Medium', False))
        audit = AuditLog.query.filter_by(action='scan_report_requested').one()
        self.assertIn(row.report_no, audit.detail)
        self.assertIn('portfolio: Atlas (9 env)', audit.detail)
        self.assertEqual(audit.actor_type, 'human')

    def test_a_project_request_row(self):
        from models.native import NativeScanReport
        report = self.enqueue(scope=self.scope(self.beta, 'project'))
        row = self.db.session.get(NativeScanReport, report.id)
        self.assertEqual((row.kind, row.environment_id, row.project_id, row.product_type_id),
                         ('project', None, self.beta.id, None))
        self.assertEqual(sorted(row.scope_json['environment_ids']),
                         sorted([self.critical.id, self.pentest.id, self.a_env.id, self.b_env.id]))

    def test_the_revision_counts_per_root_and_kind(self):
        first = self.enqueue()
        second = self.enqueue()
        project = self.enqueue(scope=self.scope(self.beta, 'project'))
        project_again = self.enqueue(scope=self.scope(self.beta, 'project'))
        other_project = self.enqueue(scope=self.scope(self.alpha, 'project'))
        self.assertEqual([r.revision for r in (first, second, project, project_again, other_project)],
                         [1, 2, 1, 2, 1])
        self.assertEqual(len({r.report_no for r in (first, second, project)}), 3)

    def test_options_given_to_enqueue_replace_the_scopes(self):
        report = self.enqueue(options={'min_severity': 'High', 'environment_type': 'pentest', 'language': 'tr'})
        self.assertEqual((report.options['min_severity'], report.options['environment_type'], report.language),
                         ('High', 'pentest', 'tr'))
        self.assertEqual(report.scope_json['environment_ids'], [self.pentest.id])

    def test_the_scope_is_frozen_when_the_request_is_made(self):
        from services import scan_report_portfolio as pf
        from services import scan_report_service as svc
        report = self.enqueue()
        frozen = report.scope_json
        self.assertEqual(frozen['kind'], 'portfolio')
        self.assertEqual(frozen['root'], {'id': self.portfolio.id, 'name': 'Atlas'})
        self.assertEqual(len(frozen['environment_ids']), 9)
        self.assertEqual(frozen['project_ids'], [self.alpha.id, self.beta.id, self.gamma.id])
        self.assertEqual(frozen['environment_type'], 'all')
        self.assertEqual(frozen['excluded'], [])
        added = self.make_environment(self.gamma, 'Added later', findings=[('late', 'Critical', {})])
        self.db.session.commit()
        scope = svc.scope_for_report(report)
        self.assertIsInstance(scope, pf.PortfolioScope)
        self.assertNotIn('Added later', self.names(scope))
        data = svc.collect_for(scope)
        self.assertNotIn(added.id, [e['id'] for e in data['environments']])
        self.assertNotIn('late', [f['title'] for f in data['findings']])
        # The next request sees it, and numbers itself the next revision.
        later = self.enqueue()
        self.assertIn(added.id, later.scope_json['environment_ids'])
        self.assertEqual(later.revision, 2)
        self.assertIn('Added later', self.names(self.scope()))

    def test_a_removed_environment_is_excluded_and_a_removed_project_keeps_its_name(self):
        from models.native import NativeEnvironment
        from services import scan_report_service as svc
        report = self.enqueue()
        gone_id = self.unscanned.id
        self.db.session.delete(self.db.session.get(NativeEnvironment, gone_id))
        self.db.session.commit()
        scope = svc.scope_for_report(report)
        self.assertEqual(scope.excluded, [{'environment_id': gone_id, 'reason': 'removed'}])
        self.assertNotIn('Not scanned', self.names(scope))
        data = svc.collect_for(scope)
        self.assertEqual(data['scope']['excluded'], [{'environment_id': gone_id, 'reason': 'removed'}])
        self.assertEqual(data['scope']['environment_count'], 8)

    def test_an_environment_moved_out_of_the_frozen_projects_is_left_out_with_a_note(self):
        # Review 086 R3: an admin moves one of the project's environments to a project the requester may not own
        # between the request and the render; the report does not draw it.
        from models.native import NativeEnvironment
        from services import scan_report_service as svc
        report = self.enqueue(scope=self.scope(self.beta, 'project'))
        moved = (self.db.session.query(NativeEnvironment)
                 .filter(NativeEnvironment.id.in_(report.scope_json['environment_ids'])).first())
        moved_id, moved_name = moved.id, moved.name
        moved.product_id = self.alpha.id
        self.db.session.commit()
        scope = svc.scope_for_report(report)
        self.assertEqual(scope.excluded, [{'environment_id': moved_id, 'reason': 'moved'}])
        self.assertNotIn(moved_id, [e.id for e in scope.environments])
        data = svc.collect_for(scope)
        self.assertNotIn(moved_id, [e['id'] for e in data['environments']])
        self.assertEqual(data['scope']['excluded'], [{'environment_id': moved_id, 'reason': 'moved'}])
        self.assertTrue(moved_name)

    def test_the_document_control_is_the_rows(self):
        from services import scan_report_service as svc
        report = self.enqueue()
        data = svc.collect_for(svc.scope_for_report(report))
        self.assertEqual((data['document']['report_no'], data['document']['revision']), (report.report_no, 1))
        self.assertEqual(data['document']['requested_by'], {'name': 'Zeynep Kaya', 'role': 'sec_admin'})
        self.assertEqual(svc.runs_without_scan_metadata(report), 0)

    def test_too_many_rows_are_refused_at_once(self):
        from models.native import NativeScanReport
        from services import scan_report_portfolio as pf
        with patch.object(pf, 'PORTFOLIO_MAX_ROWS', 3):
            with self.assertRaises(pf.PortfolioTooLarge):
                self.enqueue()
        self.assertEqual(NativeScanReport.query.count(), 0)
        with patch.object(pf, 'PORTFOLIO_MAX_ENVIRONMENTS', 3):
            with self.assertRaises(pf.TooManyEnvironments):
                self.enqueue()
        self.assertEqual(NativeScanReport.query.count(), 0)

    def test_a_request_needs_a_user(self):
        from services import scan_report_service as svc
        with self.assertRaises(svc.ScanReportError):
            svc.enqueue(self.scope(), None, None)

    def test_a_portfolio_with_no_scan_at_all_is_still_a_request(self):
        from models.native import NativeProduct, NativeProject
        s = self.db.session
        bare = NativeProduct(name='Bare portfolio')
        s.add(bare)
        s.flush()
        project = NativeProject(name='bare-project', prod_type_id=bare.id)
        s.add(project)
        s.flush()
        self.make_environment(project, 'Never', scan=False)
        s.commit()
        report = self.enqueue(scope=self.scope(bare))
        self.assertEqual(report.status, 'queued')

    def test_the_environment_scope_dispatches_as_before(self):
        from services import scan_report_service as svc
        env = svc.resolve_scope(self.plain)
        self.assertEqual(env.kind, 'environment')
        report = svc.enqueue(env, None, self.user)
        self.assertEqual((report.kind, report.environment_id, report.project_id),
                         ('environment', self.plain.id, self.alpha.id))
        self.assertIsInstance(svc.scope_for_report(report), svc.ReportScope)
        self.assertEqual(without_document(svc.collect_for(svc.scope_for_report(report))),
                         without_document(svc.collect(svc.scope_for_report(report))))


class MeasurementTestCase(unittest.TestCase):
    """40 environments of 500 light rows each (the portfolio's whole cap is `PORTFOLIO_MAX_ROWS`, 20,000): the time and
    memory of `collect_portfolio`. The figures are printed (`-s`); the asserts are a generous guard, not the target."""

    ENVIRONMENTS, ROWS = 40, 500

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')

    def seed(self):
        from models.native import (NativeEnvironment, NativeFinding, NativeFindingObservation, NativeProduct,
                                   NativeProject, NativeScanTool, NativeTest, NativeTestImport)
        s = self.db.session
        portfolio = NativeProduct(name='Big')
        s.add(portfolio)
        s.flush()
        projects = [NativeProject(name=f'project-{n}', prod_type_id=portfolio.id) for n in range(8)]
        tool = NativeScanTool(name='Trivy Scan', category='sca')
        s.add_all(projects + [tool])
        s.flush()
        severities = ['Critical'] * 5 + ['High'] * 40 + ['Medium'] * 200 + ['Low'] * 255
        day = dt.date(2026, 9, 1)
        for n in range(self.ENVIRONMENTS):
            env = NativeEnvironment(name=f'env-{n:02d}', product_id=projects[n % len(projects)].id)
            s.add(env)
            s.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Trivy Scan', scan_date=day)
            s.add(test)
            s.flush()
            run = NativeTestImport(test_id=test.id, created=dt.datetime(2026, 9, 1, 8, 0), status='ok')
            s.add(run)
            s.flush()
            s.bulk_insert_mappings(NativeFinding, [
                {'test_id': test.id, 'title': f'finding {n}-{i} in a component with a fairly long title',
                 'severity': severities[i], 'active': i % 7 != 0, 'duplicate': False, 'false_p': False,
                 'risk_accepted': False, 'out_of_scope': False, 'under_review': False, 'date': day,
                 'created': dt.datetime(2026, 9, 1, 8, 0), 'file_path': f'src/module{i % 40}/file{i}.py',
                 'line': i, 'component_name': f'component-{i % 60}', 'component_version': '1.0.%d' % (i % 9),
                 'cwe': str(79 + i % 20), 'tags': ['OWASP-A0%d:2025' % (1 + i % 9), 'sca'],
                 'priority': (i * 7) % 1000}
                for i in range(self.ROWS)])
            ids = [row[0] for row in s.query(NativeFinding.id).filter(NativeFinding.test_id == test.id).all()]
            s.bulk_insert_mappings(NativeFindingObservation, [
                {'test_import_id': run.id, 'finding_id': fid, 'test_id': test.id, 'environment_id': env.id,
                 'scan_tool_id': tool.id, 'outcome': 'seen_unchanged', 'scan_date': day} for fid in ids])
        s.commit()
        return portfolio

    def test_forty_environments_of_five_hundred_rows(self):
        from services import scan_report_portfolio as pf
        from services import scan_report_service as svc
        portfolio = self.seed()
        scope = pf.resolve_portfolio_scope(portfolio, 'portfolio', {'min_severity': 'Info'})
        self.assertEqual(len(scope.environments), self.ENVIRONMENTS)
        self.assertEqual(pf.count_rows_portfolio(scope), self.ENVIRONMENTS * self.ROWS)
        self.db.session.expire_all()
        gc.collect()
        before_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        started = time.perf_counter()
        data = svc.collect_for(scope)
        seconds = time.perf_counter() - started
        after_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        self.assertEqual(data['counts']['total'], self.ENVIRONMENTS * self.ROWS)
        self.assertEqual(len(data['findings']), pf.PORTFOLIO_TOP_FINDINGS)
        self.assertEqual(len(data['environments']), self.ENVIRONMENTS)
        self.assertLessEqual(max(sum(1 for f in data['findings'] if f['environment_id'] == e['id'])
                                 for e in data['environments']), pf.PORTFOLIO_TOP_PER_ENVIRONMENT)
        snapshot = svc.canonical_snapshot(data, with_document=True)
        # Peak Python allocations of a second pass, which tracemalloc slows down (its time is not the figure above).
        self.db.session.expire_all()
        gc.collect()
        tracemalloc.start()
        svc.collect_for(scope)
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print('\nRPT08_MEASURE environments=%d rows=%d seconds=%.1f maxrss_before_mb=%.0f maxrss_after_mb=%.0f '
              'tracemalloc_peak_mb=%.1f snapshot_kb=%.0f' % (
                  self.ENVIRONMENTS, self.ENVIRONMENTS * self.ROWS, seconds, before_kb / 1024, after_kb / 1024,
                  peak / 1048576, len(snapshot) / 1024))
        self.assertLess(seconds, 120)
        self.assertLess(peak, 500 * 1048576)


if __name__ == '__main__':
    unittest.main()
