"""DAST-16: DAST metrics on the Product page.

- Per host: last scan, open findings by severity (the robust-active rule), routed and unrouted counts; they equal what
  the findings themselves count, the routing page's unrouted figure, and the reader's scope.
- The visited-URL count of the last uploads (`routing.visit_evidence.urls`), oldest first.
- A Product with no DAST finding and no visit evidence shows no card at all.
- Statement count: two statements however many hosts and uploads there are.
"""
import io
import os
import sys
import unittest
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.test_dast_01_import_routing import HOST, _zap
from tests.test_dast_02_routing_page import PAYLOAD, RoutingPageSetup

OTHER = 'https://api.y.com'


class DastMetricsTest(RoutingPageSetup, unittest.TestCase):
    """The base upload (shop-gateway): app.example.com has /api/billing/invoices (routed to shop-billing), /api/billingx,
    /api/users/1, /home and /home/ (unrouted), plus one finding with no web address. A second upload, as another
    stream, puts two findings on api.y.com."""

    def setUp(self):
        super().setUp()
        self.shop_id, self.gateway_id, self.billing_id = self.shop.id, self.gateway.id, self.billing.id
        self._upload(_zap(f'{OTHER}/v1/a', f'{OTHER}/v1/b'), service='api', build='2')

    def _upload(self, payload, *, service, build, visited=None, reimport=False):
        from services.import_service import ImportService
        service_ = ImportService(self.db.session)
        method = service_.reimport_scan if reimport else service_.import_scan
        extra = {'close_old_findings': True} if reimport else {}
        return method(product_name='shop-gateway', project_name='dast', environment_name='dast',
                      scan_type='ZAP Scan', file_obj=io.BytesIO(payload), filename='zap.xml', branch_tag='main',
                      service=service, commit_hash=format(int(build), 'x').rjust(40, '0'), build_id=build, scan_date=date.today(),
                      visited_urls=visited, **extra)

    def _metrics(self, scope=None):
        from services.dast_metrics_service import product_dast_metrics
        return product_dast_metrics(self.db.session, self.shop_id, scope)

    def _by_host(self, scope=None):
        return {h.host: h for h in self._metrics(scope)['hosts']}

    def _oracle(self, project_ids=None):
        """What the findings themselves say: every DAST finding of the Product, host by the routing normaliser, open by
        the robust-active rule (the Python twin of the SQL filter)."""
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        from services.dast_route_service import finding_url, url_parts
        from services.findings_service import FindingsService
        query = (self.db.session.query(NativeFinding)
                 .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                 .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                 .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                 .filter(NativeProject.prod_type_id == self.shop_id))
        if project_ids is not None:
            query = query.filter(NativeProject.id.in_(project_ids))
        out = {}
        for finding in query.all():
            url = finding_url(finding)
            host = url_parts(url)[0] if url else None
            row = out.setdefault(host, {'open': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0,
                                        'routed': 0, 'unrouted': 0})
            if not FindingsService.is_robust_active(finding):
                continue
            row['open'] += 1
            row[(finding.severity or 'info').lower() if (finding.severity or '').lower() in row else 'info'] += 1
            if finding.dast_route_state in ('routed', 'unrouted'):
                row[finding.dast_route_state] += 1
        return out

    @staticmethod
    def _numbers(h):
        return {'open': h.open, 'critical': h.mix[0], 'high': h.mix[1], 'medium': h.mix[2], 'low': h.mix[3],
                'info': h.info, 'routed': h.routed, 'unrouted': h.unrouted}

    def _close(self, title_tail, **state):
        from models.native import NativeFinding
        finding = self.db.session.query(NativeFinding).filter(NativeFinding.title == f'Issue at {title_tail}').one()
        for name, value in state.items():
            setattr(finding, name, value)
        self.db.session.commit()

    # -- the numbers ------------------------------------------------------------------------------------------------

    def test_per_host_numbers_equal_what_the_findings_count(self):
        self._close(f'{HOST}/home/', false_p=True)
        self._close(f'{OTHER}/v1/b', mitigated=datetime(2026, 1, 1), active=False)
        hosts = self._by_host()
        self.assertEqual({h: self._numbers(row) for h, row in hosts.items()}, self._oracle())
        # And the figures the fixture was built to give: 4 High open on app.example.com (the false positive is out), one of
        # them routed, three not; the Low finding with no address is its own row.
        self.assertEqual(self._numbers(hosts['app.example.com']),
                         {'open': 4, 'critical': 0, 'high': 4, 'medium': 0, 'low': 0, 'info': 0, 'routed': 1,
                          'unrouted': 3})
        self.assertEqual(hosts[None].mix[3], 1)
        self.assertEqual(hosts[OTHER.removeprefix('https://')].open, 1)

    def test_unrouted_adds_up_to_the_routing_page(self):
        from services.dast_route_service import unrouted_open_count, unrouted_overview
        metrics = self._metrics()
        self.assertEqual(sum(h.unrouted for h in metrics['hosts']), unrouted_open_count(self.db.session, self.shop_id))
        self.assertEqual(sum(h.unrouted for h in metrics['hosts']),
                         unrouted_overview(self.db.session, self.shop_id)['open'])
        self.assertEqual(metrics['open'], sum(h.open for h in metrics['hosts']))

    def test_a_host_with_every_finding_closed_stays_listed_with_its_last_scan(self):
        self._close(f'{OTHER}/v1/a', false_p=True)
        self._close(f'{OTHER}/v1/b', risk_accepted=True)
        host = self._by_host()['api.y.com']
        self.assertEqual((host.open, host.mix, host.last_scan), (0, (0, 0, 0, 0), date.today()))

    def test_hosts_are_ordered_by_open_findings_and_the_unaddressed_row_is_last(self):
        hosts = [h.host for h in self._metrics()['hosts']]
        self.assertEqual(hosts, ['app.example.com', 'api.y.com', None])

    def test_the_numbers_follow_the_readers_scope(self):
        scope = [self.billing_id]
        hosts = self._by_host(scope)
        self.assertEqual(set(hosts), {'app.example.com'})
        self.assertEqual({h: self._numbers(row) for h, row in hosts.items()}, self._oracle(scope))
        self.assertEqual((hosts['app.example.com'].open, hosts['app.example.com'].routed, hosts['app.example.com'].unrouted), (1, 1, 0))
        self.assertIsNone(self._metrics([]), 'an empty scope sees nothing, not everything')

    # -- the visited-URL trend ---------------------------------------------------------------------------------------

    def test_the_trend_is_the_visited_url_count_of_the_last_uploads_oldest_first(self):
        self.assertEqual(self._metrics()['trend'], [], 'no upload so far carried visit evidence')
        for build, count in (('3', 2), ('4', 5), ('5', 3)):
            urls = [f'{HOST}/home/{n}' for n in range(count)]
            self._upload(PAYLOAD, service='web', build=build, visited=urls, reimport=True)
        metrics = self._metrics()
        self.assertEqual(metrics['trend_urls'], [2, 5, 3])
        self.assertEqual([p['truncated'] for p in metrics['trend']], [False] * 3)
        self.assertEqual([p['at'] for p in metrics['trend']], sorted(p['at'] for p in metrics['trend']))

    def test_the_trend_reads_only_the_last_eight_uploads(self):
        for number in range(10):
            self._upload(PAYLOAD, service='web', build=str(10 + number), reimport=True,
                         visited=[f'{HOST}/home/{n}' for n in range(number + 1)])
        self.assertEqual(self._metrics()['trend_urls'], list(range(3, 11)))

    # -- nothing to show ---------------------------------------------------------------------------------------------

    def test_a_product_with_no_dast_import_shows_nothing(self):
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool, \
            NativeTest
        from services.dast_metrics_service import product_dast_metrics
        plain = NativeProduct(name='plain')
        self.db.session.add(plain)
        self.db.session.flush()
        project = NativeProject(name='plain-app', prod_type_id=plain.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id)
        tool = self.db.session.query(NativeScanTool).filter_by(name='Trivy Scan').first() or NativeScanTool(
            name='Trivy Scan', category='sca')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Trivy', scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeFinding(test_id=test.id, title='CVE-1', severity='High', date=date.today(),
                                          active=True, false_p=False, duplicate=False, out_of_scope=False,
                                          risk_accepted=False))
        self.db.session.commit()
        self.assertIsNone(product_dast_metrics(self.db.session, plain.id, None))
        self.assertIsNone(product_dast_metrics(self.db.session, plain.id, [project.id]))
        body = self._page(f'/product/{plain.id}', 'admin')
        self.assertNotIn('data-dast-metrics', body)

    # -- statement count ---------------------------------------------------------------------------------------------

    def test_two_statements_however_many_hosts_and_uploads(self):
        from services.dast_metrics_service import product_dast_metrics
        from tests import sql_counter

        def count():
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                result = product_dast_metrics(self.db.session, self.shop_id, None)
            return result, seen

        result, seen = count()
        self.assertEqual(len(seen), 2, seen)
        self.assertIn('GROUP BY', seen[0].upper())
        few_hosts = len(result['hosts'])
        for number in range(6):
            self._upload(_zap(f'https://h{number}.z.com/a', f'https://h{number}.z.com/b'), service=f'svc{number}',
                         build=str(20 + number))
        for number in range(4):
            self._upload(PAYLOAD, service='web', build=str(30 + number), reimport=True,
                         visited=[f'{HOST}/home/{n}' for n in range(number + 1)])
        result, seen = count()
        self.assertGreater(len(result['hosts']), few_hosts + 5)
        self.assertEqual(len(seen), 2, seen)

    # -- the page ----------------------------------------------------------------------------------------------------

    def _page(self, path, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        response = client.get(path)
        self.assertIn(response.status_code, (200, 302))
        return response.data.decode()

    def test_the_card_lists_the_hosts_and_the_trend(self):
        self._upload(PAYLOAD, service='web', build='3', visited=[f'{HOST}/home/1', f'{HOST}/home/2'], reimport=True)
        body = self._page(f'/product/{self.shop_id}', 'admin')
        self.assertIn('data-dast-metrics', body)
        for host in ('app.example.com', 'api.y.com'):
            self.assertIn(f'data-dast-host="{host}"', body)
        self.assertIn('data-dast-visited-trend', body)

    def test_the_card_follows_the_viewers_projects(self):
        body = self._page(f'/product/{self.shop_id}', 'billdev')       # a developer on shop-billing only
        self.assertIn('data-dast-host="app.example.com"', body)
        self.assertNotIn('data-dast-host="api.y.com"', body)
        self.assertNotIn('data-dast-host=""', body)
        body = self._page(f'/product/{self.shop_id}', 'outsider')      # no grant at all
        self.assertNotIn('data-dast-metrics', body)


if __name__ == '__main__':
    unittest.main()
