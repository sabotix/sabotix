"""DAST-18: Nessus (`Tenable Scan`) and OpenVAS findings are routed by host rules.

These scanners report a host and a port, not a URL path. A rule with `path_prefix ''` (a host-wide rule) on their host
takes their findings; a rule with a path never does; the port is not part of the match. The Unrouted tab shows one
"Whole host" row per host, the Closed column and both move previews follow the same rule, and the routing of URL
scanners is unchanged.
"""
import io
import os
import sys
import unittest
from datetime import date
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import parser_fixtures as fx
from tests.test_dast_02_routing_page import RoutingPageSetup

NESSUS, OPENVAS = 'Tenable Scan', 'OpenVAS Parser'


def _finding(uri=None, file_path=None):
    return SimpleNamespace(dast_evidence={'uri': uri} if uri else None, file_path=file_path)


class HostOnlyUnitTest(unittest.TestCase):
    """The pure part: reading a host from a location, and which rule may take it."""

    def test_the_host_of_a_location(self):
        from services.dast_route_service import host_only_location
        cases = {
            '10.0.0.5': '10.0.0.5', '10.0.0.5:22/tcp': '10.0.0.5', 'Web02.Example.com:443/tcp': 'web02.example.com',
            '192.0.2.10:8080/udp': '192.0.2.10', 'fe80::1': 'fe80::1', 'fe80::1:22/tcp': 'fe80::1',
            '[fe80::1]:22/tcp': 'fe80::1', 'db01': 'db01',
        }
        for text, host in cases.items():
            with self.subTest(text=text):
                self.assertEqual(host_only_location(text), host)
        for text in ('', None, 'https://app.example.com/a', 'host:abc', 'a/b/c', 'src/main.py', 'host name', 'u@host', '/tcp'):
            with self.subTest(text=text):
                self.assertIsNone(host_only_location(text))

    def test_the_key_reads_the_evidence_address_then_the_file_path(self):
        from services.dast_route_service import HOST_ONLY_PREFIX, host_only_key
        self.assertEqual(host_only_key(_finding(uri='10.0.0.5:22/tcp', file_path='other')), ('10.0.0.5', HOST_ONLY_PREFIX))
        self.assertEqual(host_only_key(_finding(file_path='db01:3306/tcp')), ('db01', HOST_ONLY_PREFIX))
        self.assertIsNone(host_only_key(_finding()))

    def test_only_a_host_wide_rule_takes_a_host_only_finding(self):
        from services.dast_route_service import RouteDecision, decide
        host_wide = SimpleNamespace(id=1, host='10.0.0.5', path_prefix='', enabled=True)
        path_rule = SimpleNamespace(id=2, host='10.0.0.5', path_prefix='/api', enabled=True)
        root_rule = SimpleNamespace(id=3, host='10.0.0.5', path_prefix='/', enabled=True)
        port_rule = SimpleNamespace(id=4, host='10.0.0.5:8443', path_prefix='', enabled=True)
        off = SimpleNamespace(id=5, host='10.0.0.5', path_prefix='', enabled=False)
        finding = _finding(uri='10.0.0.5:22/tcp')
        self.assertEqual(decide([host_wide], finding, True), RouteDecision(host_wide, None))
        self.assertEqual(decide([path_rule, root_rule, port_rule, off], finding, True),
                         RouteDecision(None, 'no_matching_rule'))
        self.assertEqual(decide([path_rule, host_wide], _finding(file_path='10.0.0.5'), True),
                         RouteDecision(host_wide, None))
        self.assertEqual(decide([host_wide], _finding(), True), RouteDecision(None, 'no_url'))

    def test_a_url_scanner_is_decided_as_before(self):
        from services.dast_route_service import RouteDecision, decide
        host_wide = SimpleNamespace(id=1, host='app.example.com', path_prefix='', enabled=True)
        api = SimpleNamespace(id=2, host='app.example.com', path_prefix='/api', enabled=True)
        self.assertEqual(decide([host_wide, api], _finding(uri='https://app.example.com/api/v1')), RouteDecision(api, None))
        self.assertEqual(decide([host_wide, api], _finding(uri='https://app.example.com/home')),
                         RouteDecision(host_wide, None))
        # A host-only location is not a URL for a URL scanner.
        self.assertEqual(decide([host_wide], _finding(uri='app.example.com:443/tcp')), RouteDecision(None, 'no_url'))

    def test_the_scanner_kinds(self):
        from services.dast_route_service import is_host_only_scanner, is_routed_scanner
        for name in (NESSUS, OPENVAS):
            self.assertTrue(is_host_only_scanner(SimpleNamespace(name=name, category='dast')))
            self.assertTrue(is_routed_scanner(SimpleNamespace(name=name, category='dast')))
            self.assertTrue(is_routed_scanner(SimpleNamespace(name=name, category=None)))
        self.assertFalse(is_host_only_scanner(SimpleNamespace(name='ZAP Scan', category='dast')))
        self.assertFalse(is_host_only_scanner(None))
        self.assertFalse(is_routed_scanner(SimpleNamespace(name=NESSUS, category='sca')))


class HostOnlyRoutingTest(RoutingPageSetup, unittest.TestCase):
    """The shop Product of the routing page tests, with a Nessus and an OpenVAS upload to shop-gateway."""

    def _rule(self, host, prefix='', target=None, enabled=True):
        from services.dast_route_service import save_route
        from utils.audit import system_actor
        rule = save_route(self.db.session, product_id=self.shop.id, host=host, path_prefix=prefix,
                          target_project_id=(target or self.billing).id, enabled=enabled,
                          actor=system_actor('sec-admin'))
        self.db.session.commit()
        return rule

    def _upload(self, scan_type, filename, name):
        from services.import_service import ImportService
        ImportService(self.db.session).import_scan(
            product_name='shop-gateway', project_name='dast', environment_name='infra', scan_type=scan_type,
            file_obj=io.BytesIO(fx.read_fixture(scan_type, filename)), filename=name, branch_tag='main',
            service='infra', commit_hash='c' * 40, build_id='3', scan_date=date.today())

    def _rows(self, tool):
        """(host of the finding, mark, reason, Project) of every finding of `tool`."""
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
        from services.dast_route_service import host_only_key
        self.db.session.expire_all()
        rows = (self.db.session.query(NativeFinding.file_path, NativeFinding.dast_route_state,
                                      NativeFinding.dast_unrouted_reason, NativeProject.name)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                .filter(NativeScanTool.name == tool).all())
        return [(host_only_key(_finding(file_path=path))[0], state, reason, project)
                for path, state, reason, project in rows]

    def test_a_nessus_finding_is_routed_by_a_host_rule(self):
        rule = self._rule('10.0.0.5')
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        rows = self._rows(NESSUS)
        mine = [row for row in rows if row[0] == '10.0.0.5']
        other = [row for row in rows if row[0] == 'web02.example.com']
        self.assertTrue(mine and other)
        self.assertEqual({(state, project) for _h, state, _r, project in mine}, {('routed', 'shop-billing')})
        self.assertEqual({(state, reason, project) for _h, state, reason, project in other},
                         {('unrouted', 'no_matching_rule', 'shop-gateway')})
        from models.native import NativeFinding
        routed = self.db.session.query(NativeFinding).filter(NativeFinding.dast_route_id == rule.id).count()
        self.assertEqual(routed, len(mine))

    def test_a_path_rule_never_takes_a_host_only_finding(self):
        self._rule('10.0.0.5', '/api')
        self._rule('web02.example.com:443', '/home')
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        self.assertEqual({(state, reason, project) for _h, state, reason, project in self._rows(NESSUS)},
                         {('unrouted', 'no_matching_rule', 'shop-gateway')})

    def test_a_rule_with_a_port_does_not_take_them(self):
        self._rule('10.0.0.5:22')
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        self.assertEqual({state for _h, state, _r, _p in self._rows(NESSUS)}, {'unrouted'})

    def test_an_openvas_finding_is_routed_by_a_host_rule(self):
        self._rule('192.0.2.10')
        self._upload(OPENVAS, 'findings.xml', 'o.xml')
        rows = self._rows(OPENVAS)
        self.assertEqual({(state, project) for host, state, _r, project in rows if host == '192.0.2.10'},
                         {('routed', 'shop-billing')})
        self.assertEqual({(state, reason, project) for host, state, reason, project in rows if host == '192.0.2.11'},
                         {('unrouted', 'no_matching_rule', 'shop-gateway')})

    def test_url_scanner_routing_is_unchanged_beside_a_host_rule(self):
        def web(overview):
            return ({(g['host'], r['path']): r['count'] for g in overview['hosts'] for r in g['rows']
                     if not r['host_only']}, overview['reasons']['no_url'])
        before = web(self._overview())
        self.assertEqual(before[0], {('app.example.com', '/api'): 2, ('app.example.com', '/api/users'): 1,
                                     ('app.example.com', '/api/billingx'): 1, ('app.example.com', '/home'): 2})
        self._rule('10.0.0.5')
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        self.assertEqual(web(self._overview()), before)

    # -- the Unrouted tab ------------------------------------------------------------------------------------------

    def test_the_unrouted_tab_lists_each_host_once_as_whole_host(self):
        self._rule('10.0.0.5')
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        self._upload(OPENVAS, 'findings.xml', 'o.xml')
        groups = {g['host']: g for g in self._overview()['hosts']}
        for host in ('web02.example.com', '192.0.2.10', '192.0.2.11'):
            rows = groups[host]['rows']
            self.assertEqual([(r['path'], r['host_only'], r['depth']) for r in rows], [('*', True, 1)], host)
            self.assertEqual(rows[0]['count'], groups[host]['count'])
        self.assertNotIn('10.0.0.5', groups)      # routed by the rule: not unrouted

    def test_create_rule_on_a_host_only_row_asks_for_a_host_wide_rule(self):
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing').get_data(as_text=True)
        self.assertIn('Whole host', html)
        links = [part.split('"')[0] for part in html.split('href="') if '/rules/new?' in part.split('"')[0]
                 and 'host=10.0.0.5' in part.split('"')[0]]
        self.assertTrue(links)
        for link in links:
            self.assertNotIn('prefix=%2F', link)
            self.assertNotIn('prefix=/', link)
            self.assertNotIn('prefix=%2A', link)
        self.assertIn('dast_prefix=10.0.0.5/*', html.replace('%2F', '/').replace('%2A', '*'))
        form = self.client.get(f'/product/{self.shop.id}/dast-routing/rules/new?host=10.0.0.5&prefix=')
        self.assertEqual(form.status_code, 200)

    def test_the_findings_link_lists_exactly_the_row(self):
        from models.native import NativeFinding
        from services.dast_route_service import narrow_to_url_prefix, parse_url_prefix, url_prefix_label
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        parts = parse_url_prefix('10.0.0.5/*')
        self.assertEqual(url_prefix_label(parts), '10.0.0.5/*')
        ids = {finding_id for (finding_id,) in
               narrow_to_url_prefix(self.db.session.query(NativeFinding.id), parts)}
        self.assertEqual(ids, {f.id for f in self.db.session.query(NativeFinding).all()
                               if (f.file_path or '').split(':')[0] == '10.0.0.5'
                               and not (f.file_path or '').startswith('http')})
        self.assertTrue(ids)

    def test_the_closed_column_counts_closed_host_only_findings(self):
        from models.native import NativeFinding
        from services.dast_route_service import unrouted_closed_counts
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        one = (self.db.session.query(NativeFinding).filter(NativeFinding.file_path.like('web02.example.com%'))
               .order_by(NativeFinding.id).first())
        one.false_p = True
        self.db.session.commit()
        self.assertEqual(unrouted_closed_counts(self.db.session, self.shop.id).get(('web02.example.com', '*')), 1)
        row = [r for g in self._overview()['hosts'] if g['host'] == 'web02.example.com' for r in g['rows']][0]
        self.assertEqual(row['closed'], 1)
        # A host rule takes them: nothing is left to count.
        self._rule('web02.example.com')
        self.assertNotIn(('web02.example.com', '*'), unrouted_closed_counts(self.db.session, self.shop.id))

    # -- the move previews -----------------------------------------------------------------------------------------

    def test_the_move_preview_takes_the_hosts_findings_by_a_host_wide_rule_only(self):
        from services import dast_route_move_service as moves
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        wide = moves.plan_move(self.db.session, self.shop.id, moves.draft_rule('10.0.0.5', '', self.billing.id))
        self.assertTrue(wide.candidates)
        self.assertTrue(all(c.path.startswith('10.0.0.5') for c in wide.candidates))
        pathed = moves.plan_move(self.db.session, self.shop.id, moves.draft_rule('10.0.0.5', '/api', self.billing.id))
        self.assertEqual(pathed.candidates, [])

    def test_saving_a_host_wide_rule_moves_the_findings_of_that_host(self):
        from models.native import NativeFinding
        from services import dast_route_move_service as moves
        from utils.audit import system_actor
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        rule = self._rule('10.0.0.5')
        move = moves.execute_move(self.db.session, self.shop.id, rule, actor=system_actor('sec-admin'))
        self.db.session.commit()
        self.assertIsNotNone(move)
        self.assertTrue(move.items)
        moved = {item.finding_id for item in move.items}
        self.assertEqual({(f.file_path or '').split(':')[0] for f in self.db.session.query(NativeFinding)
                          .filter(NativeFinding.id.in_(moved))}, {'10.0.0.5'})

    def test_the_suggestions_do_not_read_a_host_only_row(self):
        from services.dast_route_service import unrouted_rows
        self._upload(NESSUS, 'findings.nessus', 'a.nessus')
        rows = unrouted_rows(self.db.session, self.shop.id, include_unmarked=True)
        host_only = [row for row in rows if row.host_only]
        self.assertTrue(host_only)
        self.assertTrue(all(row.parts[1] == '*' for row in host_only))
        from services import dast_route_suggestion_service as suggestions
        hosts = {group['host'] for group in suggestions.build_suggestions(self.db.session, self.shop.id)['groups']}
        self.assertFalse(hosts & {'10.0.0.5', 'web02.example.com'})


if __name__ == '__main__':
    unittest.main()
