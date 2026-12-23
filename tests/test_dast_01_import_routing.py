"""DAST-01 part 2: a DAST report is split by URL between the uploaded Project and the Projects its rules name.

The rules and the matching are part 1 (tests/test_dast_01_routes.py). Here, against PostgreSQL:

- without rules, or for a scanner that is not a URL-reporting DAST scanner, the import is today's, field for field;
- each finding lands in the Project its URL belongs to, in the upload's stream identity, marked routed or unrouted;
- a target stream is imported only when the run has findings for it, so a clean prefix closes nothing;
- the streams commit together or not at all, a retry writes nothing, an excluded target keeps its findings home;
- every stream lock is taken up front, in one sorted order, before the first write.
"""
import io
import os
import re
import sys
import unittest
import zlib
from datetime import date
from types import SimpleNamespace
from unittest.mock import patch
from xml.sax.saxutils import escape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests import sql_counter

HOST = 'https://app.example.com'


def _zap(*uris, bare_site=None):
    """A ZAP report with one alert per URI (each alert one finding), plus an instance-less alert on `bare_site`."""
    items = ''.join(f"""
      <alertitem>
        <alert>Issue at {escape(uri)}</alert>
        <riskdesc>High (Medium)</riskdesc>
        <desc>Observed.</desc>
        <cweid>79</cweid>
        <instances><instance><uri>{escape(uri)}</uri><method>GET</method><param>q</param></instance></instances>
      </alertitem>""" for uri in uris)
    sites = f'<site name="{HOST}" host="app.example.com" port="443" ssl="true"><alerts>{items}</alerts></site>'
    if bare_site:
        sites += f"""<site name="{bare_site}" host="{bare_site}" port="443" ssl="true"><alerts><alertitem>
        <alert>Header missing</alert><riskdesc>Low (Medium)</riskdesc><desc>No header.</desc><cweid>693</cweid>
      </alertitem></alerts></site>"""
    return f'<?xml version="1.0"?><OWASPZAPReport>{sites}</OWASPZAPReport>'.encode()


FIRST = _zap(f'{HOST}/api/billing/invoices', f'{HOST}/api/billingx', f'{HOST}/api/users/1', f'{HOST}/home',
             bare_site='internal')


class DastImportRoutingTest(unittest.TestCase):

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        for target in ("services.notification_service.NotificationService.schedule_scan_notification",
                       "services.ai_review_service.trigger_batch_ai_review"):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        from models import db
        from models.native import NativeProduct, NativeProject
        self.db = db
        shop, plain = NativeProduct(name='shop'), NativeProduct(name='plain')
        db.session.add_all([shop, plain])
        db.session.flush()
        self.shop_id = shop.id
        self.gateway, self.billing, self.users, self.plain_gw = (
            NativeProject(name=name, prod_type_id=portfolio.id)
            for name, portfolio in (('shop-gateway', shop), ('shop-billing', shop), ('shop-users', shop),
                                    ('plain-gw', plain)))
        db.session.add_all([self.gateway, self.billing, self.users, self.plain_gw])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _rule(self, prefix, target, host='app.example.com'):
        from services.dast_route_service import save_route
        route = save_route(self.db.session, product_id=self.shop_id, host=host, path_prefix=prefix,
                           target_project_id=target.id)
        self.db.session.commit()
        return route

    def _import(self, payload, *, project='shop-gateway', build='1', reimport=False):
        from services.import_service import ImportProvenance, ImportService
        from utils.audit import system_actor
        provenance = ImportProvenance(channel='api_v3', actor=system_actor('DAST-01 test'),
                                      executor_name='DAST-01 test', audit_namespace='api')
        service = ImportService(self.db.session)
        return (service.reimport_scan if reimport else service.import_scan)(
            product_name=project, project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(payload), filename='zap.xml', branch_tag='main', service='web',
            commit_hash=build * 40, build_id=build, scan_date=date.today(), provenance=provenance)

    def _findings(self, project):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        return (self.db.session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .filter(NativeEnvironment.product_id == project.id).order_by(NativeFinding.file_path).all())

    def _audit(self):
        from models.dashboard import AuditLog
        return (self.db.session.query(AuditLog).filter(AuditLog.target_type == 'test_import')
                .order_by(AuditLog.id).all())

    def _snapshot(self, test_import, project):
        """What an import leaves behind, with ids and the Project's name taken out."""
        from models.native import NativeTest
        test = self.db.session.get(NativeTest, test_import.test_id)
        audits = [a for a in self._audit() if a.target_id == str(test_import.id)]
        return {
            'import': (test_import.status, test_import.findings_new, test_import.findings_closed,
                       test_import.findings_reactivated, test_import.findings_untouched,
                       test_import.close_skip_reason),
            'stream': (test.title, test.service, test.branch_tag, test.environment.name, test.scan_tool.name),
            'findings': [(f.title, f.file_path, f.severity, f.active, f.unique_id_from_tool, f.hash_code)
                         for f in self._findings(project)],
            'audit': [(a.action, re.sub(r'#\d+', '#N', a.detail).replace(project.name, 'P')) for a in audits],
        }

    # -- no rules: today's path ------------------------------------------------------------------------------------

    def test_without_rules_the_import_takes_todays_path(self):
        from services.import_service import ImportService
        self._rule('/api/billing', self.billing)          # a rule in another Product changes nothing here
        with patch.object(ImportService, '_import_with_routing', side_effect=AssertionError('routed')):
            test_import = self._import(FIRST, project='plain-gw')
        findings = self._findings(self.plain_gw)
        self.assertEqual(len(findings), 5)
        self.assertEqual({(f.dast_route_state, f.dast_route_id, f.dast_unrouted_reason) for f in findings},
                         {(None, None, None)})
        self.assertEqual((test_import.routing, test_import.parent_import_id), (None, None))
        self.assertEqual([(a.action, a.target_id) for a in self._audit()],
                         [('api_import_scan', str(test_import.id))])
        self.assertIn('scan_type=ZAP Scan; project=plain-gw; new=5; closed=0', self._audit()[0].detail)

    def test_a_rule_that_takes_nothing_leaves_the_upload_as_it_is_without_rules(self):
        """The routed path's upload stream is today's import: same counts, stream, findings and audit."""
        plain = self._import(FIRST, project='plain-gw')
        self._rule('', self.billing, host='other.example.com')
        routed = self._import(FIRST, project='shop-gateway')
        self.assertEqual(self._snapshot(routed, self.gateway), self._snapshot(plain, self.plain_gw))
        self.assertEqual(routed.routing, {'applied': True,
                                          'targets': [{'project': 'shop-billing', 'project_id': self.billing.id,
                                                       'environment': 'dast', 'skipped': 'no_findings_under_prefix'}],
                                          'unrouted': {'count': 5, 'reasons': {'no_matching_rule': 4, 'no_url': 1}}})
        self.assertEqual({f.dast_route_state for f in self._findings(self.gateway)}, {'unrouted'})

    def test_only_dast_scanners_are_routed(self):
        from models.native import NativeScanTool
        from services.import_service import ImportService
        self._rule('/api', self.billing)
        service = ImportService(self.db.session)
        gateway = SimpleNamespace(prod_type_id=self.shop_id)
        self.assertEqual(len(service._dast_routes(gateway, SimpleNamespace(name='ZAP Scan', category='dast'))), 1)
        # A row a v2 upload created has no category yet: the built-in default of its name decides.
        self.assertEqual(len(service._dast_routes(gateway, SimpleNamespace(name='ZAP Scan', category=None))), 1)
        # DAST-18: the host-only scanners (Nessus, OpenVAS) are routed too, by host rules alone.
        for name in ('Tenable Scan', 'OpenVAS Parser'):
            with self.subTest(name=name):
                self.assertEqual(len(service._dast_routes(gateway, SimpleNamespace(name=name, category='dast'))), 1)
        for name, category in (('Semgrep JSON Report', 'sast'), ('Trivy Scan', 'sca'), ('Tenable Scan', 'sca'),
                               ('Trivy Scan', None), ('Unknown', None), ('ZAP Scan', 'sast')):
            with self.subTest(name=name, category=category):
                self.assertEqual(service._dast_routes(gateway, SimpleNamespace(name=name, category=category)), [])
        from services.scanner_catalog_service import ensure_defaults
        ensure_defaults(self.db.session)
        self.assertEqual(self.db.session.query(NativeScanTool.category).filter_by(name='ZAP Scan').scalar(), 'dast')

    # -- routing ---------------------------------------------------------------------------------------------------

    def test_each_finding_goes_to_the_project_its_url_belongs_to(self):
        from models.native import NativeEnvironment, NativeTest, NativeTestImport
        billing = self._rule('/api/billing', self.billing)
        users = self._rule('/api/users', self.users)
        origin = self._import(FIRST)

        home = {f.file_path: (f.dast_route_state, f.dast_route_id, f.dast_unrouted_reason)
                for f in self._findings(self.gateway)}
        self.assertEqual(home, {f'{HOST}/api/billingx': ('unrouted', None, 'no_matching_rule'),
                                f'{HOST}/home': ('unrouted', None, 'no_matching_rule'),
                                'internal': ('unrouted', None, 'no_url')})
        self.assertEqual([(f.file_path, f.dast_route_state, f.dast_route_id) for f in self._findings(self.billing)],
                         [(f'{HOST}/api/billing/invoices', 'routed', billing.id)])
        self.assertEqual([(f.file_path, f.dast_route_state, f.dast_route_id) for f in self._findings(self.users)],
                         [(f'{HOST}/api/users/1', 'routed', users.id)])

        # One stream per Project, all with the upload's identity; the target environment is created by name.
        origin_test = self.db.session.get(NativeTest, origin.test_id)
        parts = (self.db.session.query(NativeTestImport).filter_by(parent_import_id=origin.id)
                 .order_by(NativeTestImport.id).all())
        self.assertEqual(len(parts), 2)
        for part in parts:
            test = self.db.session.get(NativeTest, part.test_id)
            self.assertEqual((test.title, test.service, test.branch_tag, test.scan_tool_id, test.environment.name),
                             (origin_test.title, origin_test.service, origin_test.branch_tag,
                              origin_test.scan_tool_id, 'dast'))
            self.assertIsNone(part.routing)
        self.assertEqual(self.db.session.query(NativeEnvironment).filter_by(product_id=self.billing.id).count(), 1)

        self.assertEqual((origin.findings_new, [p.findings_new for p in parts]), (3, [1, 1]))
        summary = origin.routing
        self.assertEqual(summary['unrouted'], {'count': 3, 'reasons': {'no_matching_rule': 2, 'no_url': 1}})
        self.assertEqual([(t['project'], t['rules'], t['new'], t['closed'], t['created']) for t in summary['targets']],
                         [('shop-billing', [{'host': 'app.example.com', 'path_prefix': '/api/billing'}], 1, 0,
                           {'environment': True, 'stream': True}),
                          ('shop-users', [{'host': 'app.example.com', 'path_prefix': '/api/users'}], 1, 0,
                           {'environment': True, 'stream': True})])
        self.assertEqual({t['import_id'] for t in summary['targets']}, {p.id for p in parts})

        # One audit row per stream, each naming its own Project.
        self.assertEqual(sorted(re.search(r'project=([^;]+)', a.detail).group(1) for a in self._audit()),
                         ['shop-billing', 'shop-gateway', 'shop-users'])

    def test_the_next_run_lands_in_the_same_streams_and_a_clean_prefix_is_left_alone(self):
        from models.native import NativeEnvironment, NativeTest
        self._rule('/api/billing', self.billing)
        self._rule('/api/users', self.users)
        self._import(FIRST)
        second = self._import(_zap(f'{HOST}/api/billing/refunds', f'{HOST}/home'), build='2', reimport=True)

        billing = {f.file_path: f.active for f in self._findings(self.billing)}
        self.assertEqual(billing, {f'{HOST}/api/billing/invoices': False, f'{HOST}/api/billing/refunds': True})
        # Nothing under /api/users this time: its stream is not imported, so its finding stays open (K8's safe half).
        self.assertEqual([f.active for f in self._findings(self.users)], [True])
        self.assertEqual(len({t.environment_id for t in self.db.session.query(NativeTest).join(NativeEnvironment)
                              .filter(NativeEnvironment.product_id == self.billing.id)}), 1)

        targets = {t['project']: t for t in second.routing['targets']}
        self.assertEqual((targets['shop-billing']['new'], targets['shop-billing']['closed'],
                          targets['shop-billing']['created']), (1, 1, {'environment': False, 'stream': False}))
        self.assertEqual(targets['shop-users'].get('skipped'), 'no_findings_under_prefix')
        self.assertNotIn('import_id', targets['shop-users'])
        # The upload's own stream closes as always: the billingx, users and no-url findings of run 1 are gone from it.
        self.assertEqual(second.findings_closed, 2)

    def test_a_rule_added_later_closes_the_old_home_finding_and_opens_it_in_the_target(self):
        """K8: no history moves in DAST-01; the finding closes in the upload's Project and opens new in the target."""
        self._import(_zap(f'{HOST}/api/billing/invoices', f'{HOST}/home'))
        self._rule('/api/billing', self.billing)
        second = self._import(_zap(f'{HOST}/api/billing/invoices', f'{HOST}/home'), build='2', reimport=True)
        self.assertEqual({f.file_path: f.active for f in self._findings(self.gateway)},
                         {f'{HOST}/api/billing/invoices': False, f'{HOST}/home': True})
        self.assertEqual([(f.active, f.dast_route_state) for f in self._findings(self.billing)], [(True, 'routed')])
        self.assertEqual((second.findings_closed, second.routing['targets'][0]['new']), (1, 1))

    def test_a_failure_in_any_stream_writes_nothing(self):
        from models.dashboard import AuditLog
        from models.native import NativeEnvironment, NativeFinding, NativeTestImport
        from services.import_service import ImportService
        self._rule('/api/billing', self.billing)
        real = ImportService._execute_import

        def failing(importer, **kwargs):
            if kwargs['product'].id == self.billing.id:
                raise RuntimeError('target stream failed')
            return real(importer, **kwargs)

        with patch.object(ImportService, '_execute_import', failing):
            with self.assertRaisesRegex(RuntimeError, 'target stream failed'):
                self._import(FIRST)
        session = self.db.session
        self.assertEqual((session.query(NativeTestImport).count(), session.query(NativeFinding).count(),
                          session.query(AuditLog).filter_by(target_type='test_import').count(),
                          session.query(NativeEnvironment).filter_by(product_id=self.billing.id).count()),
                         (0, 0, 0, 0))

    def test_a_retry_returns_the_first_import_and_writes_nothing(self):
        from models.native import NativeFinding, NativeTestImport
        self._rule('/api/billing', self.billing)
        first = self._import(FIRST)
        first_id, first_routing = first.id, first.routing
        counts = (self.db.session.query(NativeTestImport).count(), self.db.session.query(NativeFinding).count())
        again = self._import(FIRST)
        self.assertEqual((again.id, again.routing), (first_id, first_routing))
        self.assertEqual((self.db.session.query(NativeTestImport).count(),
                          self.db.session.query(NativeFinding).count()), counts)

    def test_an_excluded_target_keeps_its_findings_in_the_upload(self):
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('EXCLUDED_TYPES', 'shop', 'Excluded types')
        settings.set('INCLUDED_PROJECTS', 'shop-gateway', 'Exceptions')
        self._rule('/api/billing', self.billing)
        origin = self._import(FIRST)
        self.assertEqual(self._findings(self.billing), [])
        by_path = {f.file_path: (f.dast_route_state, f.dast_unrouted_reason) for f in self._findings(self.gateway)}
        self.assertEqual(by_path[f'{HOST}/api/billing/invoices'], ('unrouted', 'target_excluded'))
        self.assertEqual(origin.routing['targets'], [{'project': 'shop-billing', 'project_id': self.billing.id,
                                                      'environment': 'dast', 'skipped': 'target_excluded'}])
        self.assertEqual(origin.routing['unrouted']['reasons'].get('target_excluded'), 1)

    def test_a_rule_to_the_upload_project_keeps_the_finding_home_marked_routed(self):
        own = self._rule('/home', self.gateway)
        origin = self._import(FIRST)
        home = [f for f in self._findings(self.gateway) if f.file_path == f'{HOST}/home']
        self.assertEqual([(f.dast_route_state, f.dast_route_id) for f in home], [('routed', own.id)])
        self.assertEqual(origin.routing['targets'], [])

    def test_a_real_zap_report_is_split_whole(self):
        """The PARSE-04 fixture from a real ZAP 2.16.1 run: every finding lands once, under its own prefix."""
        from services.dast_route_service import url_parts
        from services.parsers import get_parser
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers', 'ZAP Scan',
                            'real-defectdojo-zap-2.16.1-with-req-resp.xml')
        with open(path, 'rb') as handle:
            payload = handle.read()
        total = len(get_parser('ZAP Scan', self.db.session).parse_report(io.BytesIO(payload), 'zap.xml').findings)
        # DAST-19: the fixture's cache-control alert (10015, its /cpapi/api/workflow URLs among them) is one
        # site-wide finding at the host root now, so it stays in the uploaded Project; /cpapi/api/redirect is a
        # per-request path.
        self._rule('/cpapi/api/redirect', self.billing, host='example-domain.com')
        self._rule('/cpapi/api/consumer', self.users, host='example-domain.com')
        origin = self._import(payload)

        def paths(project):
            return [url_parts(f.file_path)[1] if url_parts(f.file_path) else f.file_path
                    for f in self._findings(project)]
        billing, users, home = paths(self.billing), paths(self.users), paths(self.gateway)
        self.assertTrue(billing and users and home)
        self.assertTrue(all(p.startswith('/cpapi/api/redirect') for p in billing), billing)
        self.assertTrue(all(p.startswith('/cpapi/api/consumer/') for p in users), users)
        self.assertFalse([p for p in home if p.startswith(('/cpapi/api/redirect', '/cpapi/api/consumer/'))])
        self.assertEqual(len(billing) + len(users) + len(home), total)
        self.assertEqual(origin.routing['unrouted']['count'], len(home))

    def test_a_mark_is_rewritten_when_the_next_import_sees_the_finding(self):
        self._rule('/api/billing', self.billing)
        self._import(_zap(f'{HOST}/home'))
        [finding] = self._findings(self.gateway)
        self.assertEqual((finding.dast_route_state, finding.dast_unrouted_reason), ('unrouted', 'no_matching_rule'))
        own = self._rule('/home', self.gateway)
        self._import(_zap(f'{HOST}/home'), build='2', reimport=True)
        self.db.session.refresh(finding)
        self.assertEqual((finding.dast_route_state, finding.dast_route_id, finding.dast_unrouted_reason,
                          finding.active), ('routed', own.id, None, True))

    # -- locks -----------------------------------------------------------------------------------------------------

    def test_every_stream_lock_is_taken_up_front_in_sorted_order(self):
        """Deadlock rationale, observed: a routed import takes all its stream locks before any other lock or write,
        in the order of their names; a plain import takes one. Two imports sharing streams therefore wait on the
        first shared name rather than each holding one the other needs. The Project row locks of the final
        exclusion check come after the global policy lock, which serialises them, as in a plain import."""
        from models.native import NativeEnvironment, NativeProject
        from services.scan_stream_service import StreamKey, stream_lock_name
        self._rule('/api/billing', self.billing)
        self._rule('/api/users', self.users)
        self._import(FIRST)                          # environments exist, so the second run creates none
        # only the importing thread's statements, not the post-commit work other threads do meanwhile
        with sql_counter.statements(self.db.engine) as seen:
            self._import(_zap(f'{HOST}/api/billing/x', f'{HOST}/api/users/2', f'{HOST}/home'), build='2')
        statements = seen.records

        tool_id = self._findings(self.billing)[0].test.scan_tool_id
        envs = [self.db.session.query(NativeEnvironment.id).filter_by(product_id=p.id, name='dast').scalar()
                for p in (self.gateway, self.billing, self.users)]
        names = sorted(stream_lock_name(StreamKey(env, tool_id, None, 'web', 'main')) for env in envs)
        stream_ids = [zlib.crc32(n.encode('utf-8')) for n in names]

        locks = [(i, params) for i, (sql, params) in enumerate(statements) if 'pg_advisory_xact_lock' in sql]
        stream_locks = [(i, params['lock_id']) for i, params in locks if 'lock_id' in (params or {})]
        self.assertEqual([lock_id for _i, lock_id in stream_locks], stream_ids)
        last_stream_lock = stream_locks[-1][0]
        first_write = next(i for i, (sql, _p) in enumerate(statements) if sql.lstrip().upper().startswith('INSERT'))
        first_other_lock = next(i for i, params in locks if 'lock_id' not in (params or {}))
        self.assertLess(last_stream_lock, first_write)
        self.assertLess(last_stream_lock, first_other_lock)
        self.assertTrue(all(NativeProject.__tablename__ not in sql or 'FOR UPDATE' not in sql
                            for sql, _p in statements[:last_stream_lock]))


if __name__ == '__main__':
    unittest.main()
