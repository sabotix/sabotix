"""DAST-20-A: the Hosts tab of a Product's DAST routing page (the DAST host allow-list).

Plan: internal plan DAST-20 (1.2), owner decision Q1.

- everyone who can read the page reads the Hosts tab (the lists, with no form and no button); the Product's owner, an
  admin and a sec_admin get the Product form; only an admin gets the installation-wide form;
- writes: the Product's owner writes that Product's rows (not a Product maintainer, not a Project maintainer, not
  another Product's owner); an installation-wide row (exact or suffix) is an admin's; a Product's row is never a
  suffix row;
- the shapes that can never be a scan target (IP literals in any spelling, localhost, a scheme, a path) are refused
  with the sentence on the page, and nothing is written;
- remove and turn off/on touch a row of this Product or an installation row, never another Product's (404);
- the hosts of the Product's routing rules are offered as one-click adds, never written by the rule itself;
- every change commits with its audit row; the other three tabs are what they were.
"""
import os
import sys
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from tests import pg_support


class HostsPageTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            from models import db, User
            from models.native import (NativeProduct, NativeProductMember, NativeProject, NativeProjectMember)
            from services.dast_route_service import save_route
            from utils.audit import system_actor
            shop = NativeProduct(name='hosts-shop')
            other = NativeProduct(name='hosts-other')
            db.session.add_all([shop, other])
            db.session.flush()
            web = NativeProject(name='hosts-web', prod_type_id=shop.id)
            db.session.add(web)
            db.session.flush()
            for user_id, role in (('h_admin', 'admin'), ('h_sec', 'sec_admin'), ('h_powner', 'user'),
                                  ('h_pmaint', 'user'), ('h_projmaint', 'user'), ('h_other_owner', 'user'),
                                  ('h_viewer', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.flush()
            db.session.add_all([
                NativeProductMember(product_type_id=shop.id, user_id='h_powner', access_level='owner'),
                NativeProductMember(product_type_id=shop.id, user_id='h_pmaint', access_level='maintainer'),
                NativeProductMember(product_type_id=other.id, user_id='h_other_owner', access_level='owner'),
                NativeProjectMember(product_id=web.id, user_id='h_projmaint', access_level='maintainer'),
            ])
            # Routing rules: one host a rule names that the list does not, one with a port, one an IP literal.
            for host in ('rule-host.example.com', 'ported.example.com:8443', '10.0.0.7'):
                save_route(db.session, product_id=shop.id, host=host, path_prefix='/api', target_project_id=web.id,
                           actor=system_actor('test'))
            cls.shop, cls.other, cls.web = shop.id, other.id, web.id
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_dast_scan_host'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'dast_scan_host%'"))
        self.client = self.app.test_client()
        self.url = f'/product/{self.shop}/dast-routing'

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    def rows(self, product=None):
        from models.native import NativeDastScanHost
        self.db.session.expire_all()
        query = self.db.session.query(NativeDastScanHost)
        if product == 'installation':
            query = query.filter(NativeDastScanHost.product_type_id.is_(None))
        else:
            query = query.filter(NativeDastScanHost.product_type_id == (product or self.shop))
        return query.order_by(NativeDastScanHost.id).all()

    def audits(self, action=None):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        query = self.db.session.query(AuditLog).filter(AuditLog.action.like('dast_scan_host%'))
        if action:
            query = query.filter(AuditLog.action == action)
        return query.order_by(AuditLog.id).all()

    def seed(self, host, product=None, **kwargs):
        from models import User
        admin = self.db.session.get(User, 'h_admin')
        from services import dast_scan_host_service as hosts
        return hosts.add_host(self.db.session, admin, product_type_id=None if product == 'installation'
                              else (product or self.shop), host=host, **kwargs)

    def post(self, path='/hosts', **data):
        return self.client.post(self.url + path, data=data, follow_redirects=False)

    def page(self, tab='hosts'):
        return self.client.get(self.url, query_string={'tab': tab}).get_data(as_text=True)

    # -- reading -----------------------------------------------------------------------------------------------

    def test_everyone_reads_the_tab_and_only_the_writers_get_the_forms(self):
        self.seed('app.example.com')
        self.seed('*.corp.example', product='installation')
        expectations = {'h_viewer': (False, False), 'h_projmaint': (False, False), 'h_pmaint': (False, False),
                        'h_other_owner': (False, False), 'h_powner': (True, False), 'h_sec': (True, False),
                        'h_admin': (True, True)}
        for user_id, (product_form, installation_form) in expectations.items():
            with self.subTest(user=user_id):
                self.login(user_id)
                response = self.client.get(self.url, query_string={'tab': 'hosts'})
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn('data-dast-host-row', html)
                self.assertIn('app.example.com', html)
                self.assertIn('*.corp.example', html)
                self.assertEqual('data-dast-host-form="product"' in html, product_form)
                self.assertEqual('data-dast-host-form="installation"' in html, installation_form)
                self.assertEqual('data-dast-host-remove' in html, product_form or installation_form)

    def test_the_tab_is_listed_with_its_count_and_the_other_tabs_still_render(self):
        self.seed('app.example.com')
        self.seed('b.example.com')
        self.login('h_powner')
        html = self.page()
        self.assertRegex(html, r'tab=hosts"[^>]*>\s*<span>Hosts</span>\s*<span class="m"[^>]*>2</span>')
        for tab in ('unrouted', 'rules', 'suggestions'):
            with self.subTest(tab=tab):
                other = self.page(tab)
                self.assertIn('tab=hosts', other)
                self.assertNotIn('data-dast-hosts-card', other)

    def test_an_empty_list_says_so(self):
        self.login('h_viewer')
        html = self.page()
        self.assertNotIn('data-dast-host-row', html)
        self.assertIn('data-dast-hosts-empty="installation"', html)

    # -- writing: authority --------------------------------------------------------------------------------------

    def test_the_product_owner_lists_a_host_with_its_choices_and_an_audit_row(self):
        self.login('h_powner')
        response = self.post(host='  App.Example.COM ', port='8443', http='on', active_allowed='on', note='the shop')
        self.assertEqual(response.status_code, 302)
        (row,) = self.rows()
        self.assertEqual((row.host, row.port, row.schemes, row.active_allowed, row.note, row.created_by_email),
                         ('app.example.com', 8443, 'http,https', True, 'the shop', 'h_powner@test.com'))
        (audit,) = self.audits('dast_scan_host_added')
        self.assertEqual((audit.user_email, audit.target_id), ('h_powner@test.com', str(row.id)))
        self.assertIn('app.example.com:8443', audit.detail)
        self.assertIn('app.example.com', self.client.get(response.headers['Location']).get_data(as_text=True))

    def test_the_defaults_are_https_default_ports_and_passive(self):
        self.login('h_powner')
        self.post(host='plain.example.com')
        (row,) = self.rows()
        self.assertEqual((row.port, row.schemes, row.active_allowed, row.note), (None, 'https', False, None))

    def test_a_maintainer_and_a_stranger_cannot_list_a_host(self):
        for user_id in ('h_pmaint', 'h_projmaint', 'h_viewer', 'h_other_owner'):
            with self.subTest(user=user_id):
                self.login(user_id)
                self.assertEqual(self.post(host='new.example.com').status_code, 403)
        self.assertEqual((self.rows(), self.audits()), ([], []))

    def test_an_owner_cannot_write_an_installation_row_and_sec_admin_cannot_either(self):
        for user_id in ('h_powner', 'h_sec', 'h_pmaint'):
            with self.subTest(user=user_id):
                self.login(user_id)
                self.assertEqual(self.post(host='shared.example.com', scope='installation').status_code, 403)
        self.assertEqual(self.rows('installation'), [])

    def test_an_admin_lists_an_installation_exact_row_and_a_suffix_row(self):
        self.login('h_admin')
        self.assertEqual(self.post(host='shared.example.com', scope='installation').status_code, 302)
        self.assertEqual(self.post(host='*.corp.example', scope='installation').status_code, 302)
        self.assertEqual([row.host for row in self.rows('installation')], ['shared.example.com', '*.corp.example'])
        self.assertEqual(self.rows(), [])
        self.assertEqual(len(self.audits('dast_scan_host_added')), 2)

    def test_a_product_row_is_never_a_suffix_row_not_even_for_an_admin(self):
        self.login('h_admin')
        response = self.post(host='*.example.com')
        self.assertEqual(response.status_code, 302)
        html = self.client.get(response.headers['Location']).get_data(as_text=True)
        self.assertIn('only an admin adds', html)
        self.assertEqual(self.rows(), [])

    def test_a_host_that_can_never_be_a_scan_target_is_refused_with_its_reason(self):
        self.login('h_powner')
        for host in ('127.0.0.1', '2130706433', '0x7f.0.0.1', '0177.0.0.1', '10.1.2.3', '[::1]', '::1', 'localhost',
                     'api.localhost', 'https://app.example.com', 'app.example.com/path', 'user@app.example.com',
                     'a b.example.com'):
            with self.subTest(host=host):
                response = self.post(host=host)
                self.assertEqual(response.status_code, 302)
                self.client.get(response.headers['Location'])         # consume the flash
        self.assertEqual((self.rows(), self.audits()), ([], []))
        html = self.client.get(self.client.post(self.url + '/hosts', data={'host': '127.0.0.1'}).headers['Location']
                               ).get_data(as_text=True)
        self.assertIn('not by an IP address', html)

    def test_a_bad_port_scheme_choice_or_note_writes_nothing(self):
        self.login('h_powner')
        for data in ({'host': 'a.example.com', 'port': '0'}, {'host': 'a.example.com', 'port': '70000'},
                     {'host': 'a.example.com', 'port': 'x'}, {'host': 'a.example.com', 'note': 'x' * 501},
                     {'host': 'a.example.com', 'note': 'line\nbreak'}, {'host': ''}):
            with self.subTest(data=data):
                self.assertEqual(self.post(**data).status_code, 302)
        self.assertEqual((self.rows(), self.audits()), ([], []))

    def test_a_duplicate_is_refused_and_a_second_port_is_a_second_row(self):
        self.login('h_powner')
        self.post(host='app.example.com')
        response = self.post(host='APP.example.com')
        html = self.client.get(response.headers['Location']).get_data(as_text=True)
        self.assertIn('already on the list', html)
        self.post(host='app.example.com', port='8080')
        self.assertEqual(len(self.rows()), 2)

    # -- remove and turn off ---------------------------------------------------------------------------------------

    def test_the_owner_turns_a_row_off_and_on_and_removes_it_each_with_an_audit_row(self):
        row = self.seed('app.example.com')
        self.login('h_powner')
        self.assertEqual(self.post(f'/hosts/{row.id}/toggle').status_code, 302)
        self.assertIsNotNone(self.rows()[0].disabled_at)
        self.assertIn('Turn on', self.page())
        self.assertEqual(self.post(f'/hosts/{row.id}/toggle').status_code, 302)
        self.assertIsNone(self.rows()[0].disabled_at)
        self.assertEqual(self.post(f'/hosts/{row.id}/remove').status_code, 302)
        self.assertEqual(self.rows(), [])
        self.assertEqual([a.action for a in self.audits()], ['dast_scan_host_added', 'dast_scan_host_disabled',
                                                             'dast_scan_host_enabled', 'dast_scan_host_removed'])

    def test_a_maintainer_cannot_remove_or_turn_off_a_row(self):
        row = self.seed('app.example.com')
        for user_id in ('h_pmaint', 'h_projmaint', 'h_viewer'):
            self.login(user_id)
            self.assertEqual(self.post(f'/hosts/{row.id}/remove').status_code, 403)
            self.assertEqual(self.post(f'/hosts/{row.id}/toggle').status_code, 403)
        self.assertEqual(len(self.rows()), 1)
        self.assertIsNone(self.rows()[0].disabled_at)

    def test_another_products_row_is_a_404_and_an_installation_row_is_an_admins(self):
        theirs = self.seed('theirs.example.com', product=self.other)
        shared = self.seed('shared.example.com', product='installation')
        self.login('h_powner')
        self.assertEqual(self.post(f'/hosts/{theirs.id}/remove').status_code, 404)
        self.assertEqual(self.post(f'/hosts/{shared.id}/remove').status_code, 403)
        self.assertEqual(self.post('/hosts/999999/remove').status_code, 404)
        self.login('h_admin')
        self.assertEqual(self.post(f'/hosts/{shared.id}/remove').status_code, 302)
        self.assertEqual(self.rows('installation'), [])
        self.assertEqual(len(self.rows(self.other)), 1)

    # -- suggestions -----------------------------------------------------------------------------------------------

    def test_the_hosts_of_routing_rules_are_offered_for_the_owner_and_never_listed_by_the_rule(self):
        self.login('h_powner')
        self.assertEqual(self.rows(), [])
        html = self.page()
        self.assertIn('data-dast-host-suggest="rule-host.example.com"', html)
        self.assertNotIn('data-dast-host-suggest="10.0.0.7"', html)            # an IP literal is never offered
        self.assertNotIn('data-dast-host-suggest="ported.example.com', html)    # a rule host with a port is not offered
        self.login('h_viewer')
        self.assertNotIn('data-dast-host-suggest', self.page())
        self.login('h_powner')
        self.assertEqual(self.post(host='rule-host.example.com').status_code, 302)
        self.assertNotIn('data-dast-host-suggest="rule-host.example.com"', self.page())
        self.assertEqual([row.host for row in self.rows()], ['rule-host.example.com'])

    def test_a_row_listed_for_a_rule_host_is_not_offered_again(self):
        self.seed('rule-host.example.com', port=8443)
        self.login('h_powner')
        self.assertNotIn('data-dast-host-suggest="rule-host.example.com"', self.page())


if __name__ == '__main__':
    unittest.main()
