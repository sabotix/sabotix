"""DAST-20-A: the DAST scan definition (ZAP) and the host allow-list rules behind it.

Plan: internal plan DAST-20 (sections 1.1, 1.2, 7 and part A of 9); owner decisions Q1 (who writes
hosts), the explicit confirmation of active mode, and "the application never resolves DNS".

- the ZAP option catalogue: target (kind `url`), spider minutes, mode, service and the stream title; the extra-argument
  allow-list is empty and the protected flags stay protected;
- an address that can never be a scan target is refused at save, whatever its spelling: a scheme other than http and
  https, user info, a query or fragment, an IP literal (v4 and v6, decimal, octal, hex, short and full-width forms),
  localhost and `*.localhost`, a bad port; the host and port are normalised before they are compared;
- the target must be on the allow-list of the Project's Product or the installation's: scheme, port and, for active
  mode, `active_allowed`; a disabled row does not count; a suffix row covers the names below it, never the apex;
- active mode is saved only with an explicit confirmation (who, when and for which host recorded), asks again when the
  host changes, and is dropped with passive;
- Q1: a Project maintainer saves definitions but cannot add a host; a Product owner (not a Product maintainer) writes
  that Product's rows only; an installation-wide row (exact or suffix) is an admin's;
- a rename keeps the stream title; the title cannot be sent by a form; the environment needs no repository;
- nothing runs: Run scan, schedules and the API list do not offer a ZAP definition and a run is refused;
- the pages: the ZAP form, the list, no ZAP template.
"""
import os
import sys
import unittest
from types import SimpleNamespace

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from tests import pg_support

TARGET = 'https://app.example.com/'


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            from models import db, User
            from models.native import (NativeEnvironment, NativeProduct, NativeProductMember, NativeProject,
                                       NativeProjectMember)
            shop = NativeProduct(name='dast-shop')
            other = NativeProduct(name='dast-other')
            db.session.add_all([shop, other])
            db.session.flush()
            web = NativeProject(name='dast-web', prod_type_id=shop.id)
            elsewhere = NativeProject(name='dast-elsewhere', prod_type_id=other.id)
            db.session.add_all([web, elsewhere])
            db.session.flush()
            # An environment with no repository: a "DAST Baseline" environment.
            env = NativeEnvironment(name='DAST Baseline', product_id=web.id)
            other_env = NativeEnvironment(name='Elsewhere', product_id=elsewhere.id)
            db.session.add_all([env, other_env])
            for user_id, role in (('d_admin', 'admin'), ('d_sec', 'sec_admin'), ('d_powner', 'user'),
                                  ('d_pmaint', 'user'), ('d_projmaint', 'user'), ('d_dev', 'user'),
                                  ('d_outsider', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.flush()
            db.session.add_all([
                NativeProductMember(product_type_id=shop.id, user_id='d_powner', access_level='owner'),
                NativeProductMember(product_type_id=shop.id, user_id='d_pmaint', access_level='maintainer'),
                NativeProjectMember(product_id=web.id, user_id='d_projmaint', access_level='maintainer'),
                NativeProjectMember(product_id=web.id, user_id='d_dev', access_level='developer'),
            ])
            cls.shop, cls.other, cls.web, cls.env, cls.other_env = shop.id, other.id, web.id, env.id, other_env.id
            cls.elsewhere = elsewhere.id
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            conn.execute(text('UPDATE manual_scan_job SET definition_id = NULL'))
            conn.execute(text('UPDATE scan_schedule SET definition_id = NULL'))
            conn.execute(text('DELETE FROM scan_definition_revision'))
            conn.execute(text('DELETE FROM scan_definition'))
            conn.execute(text('DELETE FROM n_dast_scan_host'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'scan_definition%' "
                              "OR action LIKE 'dast_scan_host%'"))
        from services import dast_scan_host_service as hosts
        from services import scan_definition_service as sds
        self.sds, self.hosts = sds, hosts
        # The Product's list: https only for app.example.com; plain http and active scans on their own hosts.
        self.add('app.example.com')
        self.add('plain.example.com', schemes='http,https')
        self.add('active.example.com', active_allowed=True)
        self.add('ported.example.com', port=8443)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def user(self, user_id):
        from models import User
        return self.db.session.get(User, user_id)

    def add(self, host, *, user_id='d_powner', product=None, **kwargs):
        product = self.shop if product is None else product
        return self.hosts.add_host(self.db.session, self.user(user_id),
                                   product_type_id=None if product == 'installation' else product, host=host, **kwargs)

    def create(self, user_id='d_projmaint', **kwargs):
        kwargs.setdefault('project_id', self.web)
        kwargs.setdefault('name', 'web-baseline')
        kwargs.setdefault('scanner', 'ZAP')
        kwargs.setdefault('environment_id', self.env)
        if 'options' not in kwargs:
            kwargs['options'] = {'target_url': TARGET}
        return self.sds.create_definition(self.db.session, self.user(user_id), **kwargs)

    def audits(self, like):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter(AuditLog.action.like(like)).order_by(AuditLog.id).all()

    def count(self, table):
        return self.db.session.execute(text(f'SELECT count(*) FROM {table}')).scalar()


class CatalogueTest(_Base):

    def test_the_zap_options_and_the_empty_extra_argument_allow_list(self):
        from services import k8s_scan_job_service as k8s
        catalog = self.sds.SCANNER_OPTION_CATALOG['ZAP']
        # DAST-20-D added the scan login and its check address; DAST-20-E the API document options.
        self.assertEqual(list(catalog), ['target_url', 'spider_minutes', 'mode', 'service', 'stream_title', 'login',
                                         'auth_check_url', 'api_source', 'api_spec_url', 'api_spec_path',
                                         'api_spec_ref', 'api_writes'])
        self.assertEqual(catalog['target_url'].kind, 'url')
        self.assertEqual((catalog['spider_minutes'].minimum, catalog['spider_minutes'].maximum), (1, 30))
        self.assertEqual(self.sds.EXTRA_ARG_ALLOWLIST['ZAP'], {})
        # DAST-20-B: ZAP has its adapter, but runs only once the deployment pins the ZAP image and enables ZAP.
        self.assertTrue(k8s.scanner_is_supported('ZAP'))
        self.assertIn('ZAP', self.sds.DEFINITION_ONLY_SCANNERS)
        self.assertTrue({'-t', '-m', '-z', '--hook', '-T', '-x', '-r', '-c', '-I', '-j'} <= self.sds.protected_flags('ZAP'))
        self.assertFalse(set(self.sds.EXTRA_ARG_ALLOWLIST['ZAP']) & self.sds.protected_flags('ZAP'))

    def test_extra_arguments_are_refused_the_protected_flags_with_their_own_sentence(self):
        for token in ('--hook', '--auto', '--config'):
            with self.subTest(token=token):
                with self.assertRaises(self.sds.ScanDefinitionError) as caught:
                    self.sds.assert_extra_args_allowed('ZAP', [token])
                self.assertIn('set by Sabotix', str(caught.exception))
        for tokens in (['--anything'], ['--spider=5'], ['-z'], ['-t', 'http://x.example.com'], ['value']):
            with self.subTest(tokens=tokens):
                with self.assertRaises(self.sds.ScanDefinitionError):
                    self.sds.assert_extra_args_allowed('ZAP', tokens)
        self.assertEqual(self.sds.assert_extra_args_allowed('ZAP', []), [])
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(name='with-args', extra_args=['--hook=/tmp/x'])
        self.assertEqual(self.count('scan_definition'), 0)

    def test_a_saved_definition_has_its_defaults_its_stream_and_a_normalised_target(self):
        definition = self.create(options={'target_url': 'HTTPS://App.Example.com:443'})
        self.assertEqual(definition.options, {
            'target_url': 'https://app.example.com/', 'spider_minutes': 5, 'mode': 'passive', 'service': 'web',
            'stream_title': 'DAST web-baseline'})
        self.assertEqual((definition.environment_id, definition.scope_paths, definition.version),
                         (self.env, [], 1))
        frozen = self.sds.apply_definition({}, definition)
        self.assertEqual((frozen['zap_target_url'], frozen['zap_spider_minutes'], frozen['zap_mode'],
                          frozen['zap_service'], frozen['zap_stream_title']),
                         ('https://app.example.com/', 5, 'passive', 'web', 'DAST web-baseline'))

    def test_spider_minutes_and_service_are_checked(self):
        for options in ({'spider_minutes': 0}, {'spider_minutes': 31}, {'spider_minutes': 'x'},
                        {'service': 'has space'}, {'service': 'x' * 65}, {'mode': 'aggressive'}):
            with self.subTest(options=options):
                with self.assertRaises(self.sds.ScanDefinitionError):
                    self.create(name='bad-options', options={'target_url': TARGET, **options})
        kept = self.create(name='tuned', options={'target_url': TARGET, 'spider_minutes': 30, 'service': 'orders.api'})
        self.assertEqual((kept.options['spider_minutes'], kept.options['service']), (30, 'orders.api'))

    def test_a_definition_needs_a_target_an_environment_and_no_scope_and_is_never_a_template(self):
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(options={})
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(environment_id=None)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(environment_id=self.other_env)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(scope_paths=['src'])
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.create_definition(self.db.session, self.user('d_powner'), product_type_id=self.shop, name='tpl',
                                       scanner='ZAP', options={'target_url': TARGET})
        self.assertEqual(self.count('scan_definition'), 0)

    def test_the_confirmation_keys_and_the_title_cannot_be_sent(self):
        for options in ({'active_confirmed_by': 'someone@test.com'}, {'active_confirmed_at': 'now'},
                        {'active_confirmed_host': 'app.example.com'}, {'stream_title': 'DAST other'}):
            with self.subTest(options=options):
                with self.assertRaises(self.sds.ScanDefinitionError):
                    self.create(name='forged', options={'target_url': TARGET, **options})
        self.assertEqual(self.count('scan_definition'), 0)


class TargetShapeTest(_Base):
    """Every address shape that can never be a target of ours is refused at save, and nothing is written."""

    REFUSED = (
        ('ftp://app.example.com/', 'scheme'), ('file:///etc/passwd', 'scheme'), ('javascript:alert(1)', 'scheme'),
        ('app.example.com', 'scheme'), ('//app.example.com/', 'scheme'),
        ('https://user@app.example.com/', 'userinfo'), ('https://user:pw@app.example.com/', 'userinfo'),
        ('https://app.example.com/?a=1', 'query'), ('https://app.example.com/#top', 'query'),
        ('http://127.0.0.1/', 'ip_literal'), ('http://10.1.2.3:8080/', 'ip_literal'),
        ('http://169.254.169.254/latest/meta-data/', 'ip_literal'), ('http://2130706433/', 'ip_literal'),
        ('http://017700000001/', 'ip_literal'), ('http://0x7f000001/', 'ip_literal'),
        ('http://0x7f.0x0.0x0.0x1/', 'ip_literal'), ('http://0177.0.0.1/', 'ip_literal'),
        ('http://127.1/', 'ip_literal'), ('http://0/', 'ip_literal'),
        ('http://１２７.０.０.１/', 'ip_literal'), ('http://[::1]/', 'ip_literal'),
        ('http://[::ffff:127.0.0.1]:8080/', 'ip_literal'), ('http://[2001:db8::1]/', 'ip_literal'),
        ('http://::1/', 'ip_literal'),
        ('http://localhost/', 'localhost'), ('http://LOCALHOST:8080/', 'localhost'), ('http://localhost./', 'localhost'),
        ('http://app.localhost/', 'localhost'), ('http://a.b.LocalHost/', 'localhost'),
        ('https://app.example.com:0/', 'port'), ('https://app.example.com:65536/', 'port'),
        ('https://app.example.com:abc/', 'port'), ('https://app.example.com:/', 'port'),
        ('https:///path', 'host'), ('https://exa_mple.example.com/', 'host'), ('https://a..example.com/', 'host'),
        ('https://-bad.example.com/', 'host'), ('https://' + 'a' * 64 + '.example.com/', 'host'),
        ('https://app.example.com/a b', 'characters'), ('https://app.example.com/a\nb', 'characters'),
        ('https://app.example.com\\@evil.example/', 'characters'), ('https://app.example.com/ä', 'path'),
        ('', 'empty'), ('   ', 'empty'), ('https://app.example.com/' + 'a' * 2048, 'too_long'),
    )

    def test_the_parser_names_the_reason_for_each_shape(self):
        from services import dast_target
        for url, code in self.REFUSED:
            with self.subTest(url=url[:60]):
                with self.assertRaises(dast_target.TargetRefused) as caught:
                    dast_target.parse_target(url)
                self.assertEqual(caught.exception.code, code)

    def test_a_definition_with_any_of_them_is_refused_and_nothing_is_written(self):
        for url, _code in self.REFUSED:
            with self.subTest(url=url[:60]):
                with self.assertRaises(self.sds.ScanDefinitionError):
                    self.create(name='shape', options={'target_url': url})
        self.assertEqual(self.count('scan_definition'), 0)
        self.assertEqual(self.count('scan_definition_revision'), 0)
        self.assertEqual(self.audits('scan_definition%'), [])

    def test_a_host_row_refuses_the_same_hosts(self):
        for host in ('127.0.0.1', '2130706433', '0x7f.1', '10.0.0.1', '[::1]', '::1', 'localhost', 'a.localhost',
                     'https://app.example.com', 'app.example.com/x', 'user@app.example.com', 'a b.example.com', ''):
            with self.subTest(host=host):
                with self.assertRaises(self.hosts.DastHostError):
                    self.add(host)
                with self.assertRaises(self.hosts.DastHostError):
                    self.add(host, user_id='d_admin', product='installation')
        self.assertEqual(self.count('n_dast_scan_host'), 4)         # only the four of setUp

    def test_spellings_of_one_address_compare_equal(self):
        from services import dast_target
        first = dast_target.parse_target('HTTPS://App.EXAMPLE.com.:443/')
        second = dast_target.parse_target('https://app.example.com')
        self.assertEqual((first.host, first.port, first.url), (second.host, second.port, second.url))
        self.assertEqual(first.url, 'https://app.example.com/')
        idn = dast_target.parse_target('https://Bücher.Example/')
        self.assertEqual(idn.host, 'xn--bcher-kva.example')
        self.assertEqual(dast_target.parse_target('http://app.example.com:80/x').url, 'http://app.example.com/x')
        self.assertEqual(dast_target.parse_target('http://app.example.com:8080/x').port, 8080)


class AllowListTest(_Base):

    def refused(self, **kwargs):
        before = self.count('scan_definition')
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.create(**kwargs)
        self.assertEqual(self.count('scan_definition'), before)
        return str(caught.exception)

    def test_an_unlisted_host_is_refused_with_a_sentence_naming_the_products_hosts_page(self):
        message = self.refused(options={'target_url': 'https://unlisted.example.com/'})
        self.assertIn('unlisted.example.com', message)
        self.assertIn('dast-shop', message)
        self.assertIn('Hosts tab', message)

    def test_another_products_host_does_not_count(self):
        self.add('theirs.example.com', product=self.other, user_id='d_admin')
        self.refused(options={'target_url': 'https://theirs.example.com/'})

    def test_scheme_and_port_must_match_the_row(self):
        self.refused(options={'target_url': 'http://app.example.com/'})               # https only
        self.assertEqual(self.create(name='plain', options={'target_url': 'http://plain.example.com/'}).options['target_url'],
                         'http://plain.example.com/')
        self.refused(options={'target_url': 'https://app.example.com:8443/'})           # the row has no port
        self.refused(options={'target_url': 'https://ported.example.com/'})             # the row names 8443 only
        ok = self.create(name='ported', options={'target_url': 'https://ported.example.com:8443/x'})
        self.assertEqual(ok.options['target_url'], 'https://ported.example.com:8443/x')

    def test_a_disabled_row_does_not_count_until_it_is_turned_on(self):
        from models.native import NativeDastScanHost
        row = self.db.session.query(NativeDastScanHost).filter_by(host='app.example.com').one()
        self.hosts.set_disabled(self.db.session, self.user('d_powner'), row.id, True)
        self.refused(options={'target_url': TARGET})
        self.hosts.set_disabled(self.db.session, self.user('d_powner'), row.id, False)
        self.create(options={'target_url': TARGET})

    def test_an_installation_suffix_row_covers_the_names_below_it_and_not_the_apex(self):
        self.add('*.corp.example', user_id='d_admin', product='installation')
        self.create(name='deep', options={'target_url': 'https://a.b.corp.example/'})
        self.create(name='one', options={'target_url': 'https://shop.corp.example/'})
        self.refused(options={'target_url': 'https://corp.example/'})
        self.refused(options={'target_url': 'https://notcorp.example/'})
        self.refused(options={'target_url': 'http://shop.corp.example/'})              # https only, like any row

    def test_an_installation_exact_row_serves_every_product(self):
        self.add('shared.example.com', user_id='d_admin', product='installation')
        self.create(name='shared', options={'target_url': 'https://shared.example.com/'})

    def test_the_allow_list_is_checked_again_when_the_target_changes_or_the_definition_is_turned_on(self):
        definition = self.create()
        user = self.user('d_projmaint')
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.update_definition(self.db.session, user, definition.id,
                                       options={'target_url': 'https://unlisted.example.com/'})
        self.assertEqual(self.db.session.get(type(definition), definition.id).options['target_url'], TARGET)
        self.sds.update_definition(self.db.session, user, definition.id, enabled=False)
        from models.native import NativeDastScanHost
        row = self.db.session.query(NativeDastScanHost).filter_by(host='app.example.com').one()
        self.hosts.remove_host(self.db.session, self.user('d_powner'), row.id)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.update_definition(self.db.session, user, definition.id, enabled=True)
        self.assertFalse(self.db.session.get(type(definition), definition.id).enabled)

    def test_the_application_never_resolves_a_name(self):
        import socket
        from unittest.mock import patch
        with patch.object(socket, 'getaddrinfo', side_effect=AssertionError('resolved')), \
                patch.object(socket, 'gethostbyname', side_effect=AssertionError('resolved')):
            self.create(options={'target_url': TARGET})
            self.refused(name='nope', options={'target_url': 'https://unlisted.example.com/'})
            self.hosts.target_allowed(self.db.session, self.shop, 'https://unlisted.example.com/')


class ActiveModeTest(_Base):

    ACTIVE = 'https://active.example.com/'

    def active(self, **kwargs):
        options = {'target_url': kwargs.pop('target_url', self.ACTIVE), 'mode': 'active'}
        return self.create(name=kwargs.pop('name', 'active-scan'), options=options, **kwargs)

    def test_active_mode_needs_the_explicit_confirmation(self):
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.active()
        self.assertIn('confirmation', str(caught.exception))
        self.assertEqual(self.count('scan_definition'), 0)

    def test_active_mode_needs_the_host_to_allow_it_even_with_the_confirmation(self):
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.active(target_url=TARGET, confirm_active=True)           # app.example.com is passive only
        self.assertIn('Active scans are not allowed', str(caught.exception))
        self.assertEqual(self.count('scan_definition'), 0)

    def test_a_confirmed_active_definition_records_who_when_and_for_which_host(self):
        definition = self.active(confirm_active=True)
        options = definition.options
        self.assertEqual((options['mode'], options['active_confirmed_by'], options['active_confirmed_host']),
                         ('active', 'd_projmaint@test.com', 'active.example.com'))
        self.assertRegex(options['active_confirmed_at'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')
        self.assertEqual(self.sds.apply_definition({}, definition)['zap_mode'], 'active')
        detail = self.audits('scan_definition_created')[0].detail
        self.assertIn('active_confirmed_by', detail)
        self.assertIn('https://active.example.com/ (active)', detail)

    def test_an_unchanged_active_definition_keeps_its_confirmation_and_another_host_asks_again(self):
        definition = self.active(confirm_active=True)
        user = self.user('d_projmaint')
        kept = dict(definition.options)
        again = self.sds.update_definition(self.db.session, user, definition.id, options={
            'target_url': self.ACTIVE, 'mode': 'active', 'spider_minutes': 7})
        self.assertEqual({k: again.options[k] for k in self.sds.ZAP_CONFIRMATION_KEYS},
                         {k: kept[k] for k in self.sds.ZAP_CONFIRMATION_KEYS})
        self.add('active-two.example.com', active_allowed=True)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.update_definition(self.db.session, user, definition.id, options={
                'target_url': 'https://active-two.example.com/', 'mode': 'active'})
        moved = self.sds.update_definition(self.db.session, user, definition.id, confirm_active=True, options={
            'target_url': 'https://active-two.example.com/', 'mode': 'active'})
        self.assertEqual(moved.options['active_confirmed_host'], 'active-two.example.com')

    def test_passive_drops_the_confirmation_and_switching_back_asks_again(self):
        definition = self.active(confirm_active=True)
        user = self.user('d_projmaint')
        passive = self.sds.update_definition(self.db.session, user, definition.id, options={'target_url': self.ACTIVE})
        self.assertEqual(passive.options['mode'], 'passive')
        self.assertFalse(set(self.sds.ZAP_CONFIRMATION_KEYS) & set(passive.options))
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.update_definition(self.db.session, user, definition.id,
                                       options={'target_url': self.ACTIVE, 'mode': 'active'})

    def test_removing_the_active_permission_blocks_the_next_save_of_an_active_definition(self):
        from models.native import NativeDastScanHost
        definition = self.active(confirm_active=True)
        row = self.db.session.query(NativeDastScanHost).filter_by(host='active.example.com').one()
        self.hosts.remove_host(self.db.session, self.user('d_powner'), row.id)
        self.add('active.example.com')                     # listed again, passive only
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.update_definition(self.db.session, self.user('d_projmaint'), definition.id, options={
                'target_url': self.ACTIVE, 'mode': 'active', 'spider_minutes': 9})


class AuthorityTest(_Base):

    def test_a_project_maintainer_saves_definitions_but_cannot_add_a_host(self):
        self.create(user_id='d_projmaint')
        with self.assertRaises(self.hosts.DastHostForbidden):
            self.add('new.example.com', user_id='d_projmaint')
        self.assertEqual(self.count('n_dast_scan_host'), 4)

    def test_a_developer_and_an_outsider_cannot_write_definitions_or_hosts(self):
        for user_id in ('d_dev', 'd_outsider'):
            with self.subTest(user=user_id):
                with self.assertRaises(self.sds.ScanDefinitionForbidden):
                    self.create(user_id=user_id)
                with self.assertRaises(self.hosts.DastHostForbidden):
                    self.add('new.example.com', user_id=user_id)

    def test_a_product_maintainer_is_not_a_product_owner(self):
        with self.assertRaises(self.hosts.DastHostForbidden):
            self.add('new.example.com', user_id='d_pmaint')

    def test_a_product_owner_writes_that_products_rows_only(self):
        self.add('mine.example.com', user_id='d_powner')
        with self.assertRaises(self.hosts.DastHostForbidden):
            self.add('theirs.example.com', user_id='d_powner', product=self.other)
        with self.assertRaises(self.hosts.DastHostForbidden):
            self.add('everyone.example.com', user_id='d_powner', product='installation')
        from models.native import NativeDastScanHost
        self.assertEqual(self.db.session.query(NativeDastScanHost).filter_by(product_type_id=self.other).count(), 0)

    def test_admin_and_sec_admin_write_any_products_rows(self):
        self.add('a.example.com', user_id='d_admin')
        self.add('b.example.com', user_id='d_sec')
        self.add('c.example.com', user_id='d_sec', product=self.other)

    def test_an_installation_row_exact_or_suffix_is_an_admins_only(self):
        for user_id in ('d_sec', 'd_powner', 'd_pmaint', 'd_projmaint'):
            for host in ('shared.example.com', '*.example.net'):
                with self.subTest(user=user_id, host=host):
                    with self.assertRaises(self.hosts.DastHostForbidden):
                        self.add(host, user_id=user_id, product='installation')
        row = self.add('*.example.net', user_id='d_admin', product='installation')
        self.assertTrue(row.is_suffix)
        with self.assertRaises(self.hosts.DastHostForbidden):
            self.hosts.remove_host(self.db.session, self.user('d_powner'), row.id)
        with self.assertRaises(self.hosts.DastHostForbidden):
            self.hosts.set_disabled(self.db.session, self.user('d_sec'), row.id, True)
        self.hosts.remove_host(self.db.session, self.user('d_admin'), row.id)

    def test_a_product_row_cannot_be_a_suffix_row_or_use_a_wildcard(self):
        for host in ('*.example.com', 'a.*.example.com', '*'):
            with self.assertRaises(self.hosts.DastHostError):
                self.add(host, user_id='d_admin')
        for host in ('*.com', '*.*.example.com'):
            with self.assertRaises(self.hosts.DastHostError):
                self.add(host, user_id='d_admin', product='installation')

    def test_a_duplicate_row_is_a_conflict_and_a_new_port_is_not(self):
        with self.assertRaises(self.hosts.DastHostConflict):
            self.add('APP.example.com')
        self.add('app.example.com', port=8080)
        with self.assertRaises(self.hosts.DastHostConflict):
            self.add('app.example.com', port=8080)
        self.add('app.example.com', user_id='d_admin', product='installation')       # another owner: allowed
        with self.assertRaises(self.hosts.DastHostConflict):
            self.add('app.example.com', user_id='d_admin', product='installation')

    def test_every_host_change_commits_with_its_audit_row(self):
        row = self.add('audited.example.com', schemes='http,https', active_allowed=True)
        self.hosts.set_disabled(self.db.session, self.user('d_sec'), row.id, True)
        self.hosts.set_disabled(self.db.session, self.user('d_sec'), row.id, True)     # nothing changed: no row
        self.hosts.set_disabled(self.db.session, self.user('d_sec'), row.id, False)
        self.hosts.remove_host(self.db.session, self.user('d_powner'), row.id)
        actions = [(a.action, a.user_email) for a in self.audits('dast_scan_host%') if 'audited.example.com' in a.detail]
        self.assertEqual(actions, [('dast_scan_host_added', 'd_powner@test.com'),
                                   ('dast_scan_host_disabled', 'd_sec@test.com'),
                                   ('dast_scan_host_enabled', 'd_sec@test.com'),
                                   ('dast_scan_host_removed', 'd_powner@test.com')])
        added = self.audits('dast_scan_host_added')[-1]
        self.assertIn('active scans allowed', added.detail)

    def test_a_refused_write_leaves_no_row_and_no_audit_row(self):
        before = (self.count('n_dast_scan_host'), len(self.audits('dast_scan_host%')))
        for call in (lambda: self.add('127.0.0.1'), lambda: self.add('x.example.com', user_id='d_projmaint'),
                     lambda: self.add('x.example.com', schemes='ftp'), lambda: self.add('x.example.com', port=70000),
                     lambda: self.add('x.example.com', note='bad\nnote')):
            with self.assertRaises((self.hosts.DastHostError, self.hosts.DastHostForbidden)):
                call()
        self.assertEqual((self.count('n_dast_scan_host'), len(self.audits('dast_scan_host%'))), before)


class StreamAndRunTest(_Base):

    def test_a_rename_keeps_the_stream_title(self):
        definition = self.create(name='orders-baseline')
        self.assertEqual(definition.options['stream_title'], 'DAST orders-baseline')
        user = self.user('d_projmaint')
        renamed = self.sds.update_definition(self.db.session, user, definition.id, name='orders-renamed')
        self.assertEqual((renamed.name, renamed.options['stream_title']), ('orders-renamed', 'DAST orders-baseline'))
        edited = self.sds.update_definition(self.db.session, user, definition.id, name='orders-third', options={
            'target_url': 'https://plain.example.com/', 'spider_minutes': 3})
        self.assertEqual(edited.options['stream_title'], 'DAST orders-baseline')
        self.assertEqual(self.sds.apply_definition({}, edited)['zap_stream_title'], 'DAST orders-baseline')
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.update_definition(self.db.session, user, definition.id, options={
                'target_url': TARGET, 'stream_title': 'DAST something-else'})

    def test_the_audit_row_names_the_target(self):
        definition = self.create()
        self.sds.update_definition(self.db.session, self.user('d_projmaint'), definition.id, name='renamed-only')
        for row in self.audits('scan_definition_%'):
            self.assertIn('target https://app.example.com/ (passive)', row.detail)

    def test_resolve_for_run_accepts_a_zap_definition_on_an_environment_without_a_repository(self):
        from models.native import NativeEnvironment
        definition = self.create()
        env = self.db.session.get(NativeEnvironment, self.env)
        self.assertFalse(env.source_code_management_uri)
        self.assertEqual(self.sds.resolve_for_run(self.db.session, definition, env).id, definition.id)
        other_env = self.db.session.get(NativeEnvironment, self.other_env)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.resolve_for_run(self.db.session, definition, other_env)

    def test_nothing_runs_without_the_zap_image(self):
        # Part A froze this as "nothing runs"; part B runs ZAP once the image is pinned and part C lists ZAP definitions
        # in the API and lets them be scheduled (refused at run time while ZAP is not set up). Without the image no scan
        # starts from any path.
        from routes.manual_scans import _definition_choices, _definition_scanners
        from services.manual_scan_scm_service import prepare_and_enqueue
        from models.native import NativeEnvironment
        definition = self.create()
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.sds.assert_runs_now(definition)
        self.assertIn('cannot be run yet', str(caught.exception))
        env = self.db.session.get(NativeEnvironment, self.env)
        with self.assertRaises(self.sds.ScanDefinitionError):
            prepare_and_enqueue(self.db.session, env, ref='main', definition=definition,
                                settings=SimpleNamespace(enabled=True))
        self.assertEqual(self.count('manual_scan_job'), 0)
        self.assertEqual(_definition_choices(self.web, self.env, []), [])
        self.assertNotIn('ZAP', list(_definition_scanners()))
        rows, total = self.sds.list_for_api(self.db.session, None, limit=50, offset=0)
        self.assertEqual(total, 1)   # DAST-20-C: listed for the API; starting it is what the image gates


class FormTest(_Base):

    def setUp(self):
        super().setUp()
        self.client = self.app.test_client()
        self.base = f'/project/{self.web}/scan-definitions'

    def login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    def form(self, **extra):
        data = {'scanner': 'ZAP', 'name': 'web-baseline', 'environment_id': str(self.env), 'enabled': 'on',
                'opt_target_url': TARGET, 'opt_spider_minutes': '', 'opt_mode': 'passive', 'opt_service': '',
                'extra_args': ''}
        data.update(extra)
        return data

    def test_the_first_step_offers_zap_to_a_project_and_not_to_a_product_template(self):
        self.login('d_projmaint')
        self.assertIn('data-definition-scanner="ZAP"', self.client.get(self.base + '/new').get_data(as_text=True))
        self.login('d_powner')
        templates = f'/product/{self.shop}/scan-templates/new'
        self.assertNotIn('data-definition-scanner="ZAP"', self.client.get(templates).get_data(as_text=True))
        html = self.client.get(templates, query_string={'scanner': 'ZAP'}).get_data(as_text=True)
        self.assertNotIn('data-definition-form', html)

    def test_the_zap_form_has_its_fields_a_required_environment_and_no_scope(self):
        self.login('d_projmaint')
        html = self.client.get(self.base + '/new', query_string={'scanner': 'ZAP'}).get_data(as_text=True)
        self.assertIn('data-definition-form="ZAP"', html)
        for option in self.sds.SCANNER_OPTION_CATALOG['ZAP']:
            self.assertIn(f'data-definition-option="{option}"', html, option)
        self.assertNotIn('name="scope"', html)
        self.assertIn('name="confirm_active"', html)
        self.assertNotIn('name="opt_stream_title"', html)
        self.assertNotIn('data-definition-allowed-flags', html)
        self.assertNotIn('All environments', html)
        # SELECTOR-STD-01 A14: the control is `ui.scope_select`, which puts its own attribute between the name and `required`
        self.assertRegex(html, r'id="definitionEnvironment" name="environment_id"[^>]*\srequired')

    def test_a_project_maintainer_creates_a_definition_and_the_stream_is_shown_fixed(self):
        from models.manual_scan import ScanDefinition
        self.login('d_projmaint')
        response = self.client.post(self.base + '/new', data=self.form())
        self.assertEqual(response.status_code, 302)
        definition = self.db.session.query(ScanDefinition).one()
        self.assertEqual(definition.options['stream_title'], 'DAST web-baseline')
        html = self.client.get(f'{self.base}/{definition.id}/edit').get_data(as_text=True)
        self.assertRegex(html, r'data-definition-stream-title>\s*DAST web-baseline')
        self.assertNotIn('name="opt_stream_title"', html)
        listing = self.client.get(self.base).get_data(as_text=True)
        self.assertIn('web-baseline', listing)
        self.assertNotIn('data-definition-run-now', listing)
        self.assertNotIn('data-definition-schedule-link', listing)

    def test_the_form_refuses_what_the_service_refuses_and_keeps_what_was_typed(self):
        self.login('d_projmaint')
        for url, fragment in (('https://unlisted.example.com/', 'DAST host list'),
                              ('http://127.0.0.1/', 'DNS name'), ('ftp://app.example.com/', 'http://')):
            with self.subTest(url=url):
                response = self.client.post(self.base + '/new', data=self.form(opt_target_url=url))
                self.assertEqual(response.status_code, 422)
                html = response.get_data(as_text=True)
                self.assertIn(fragment, html)
                self.assertIn(url, html)
        self.assertEqual(self.count('scan_definition'), 0)

    def test_active_mode_asks_for_the_confirmation_and_the_edit_page_shows_who_confirmed(self):
        self.login('d_projmaint')
        data = self.form(opt_target_url='https://active.example.com/', opt_mode='active')
        refused = self.client.post(self.base + '/new', data=data)
        self.assertEqual(refused.status_code, 422)
        self.assertEqual(self.count('scan_definition'), 0)
        self.assertEqual(self.client.post(self.base + '/new', data={**data, 'confirm_active': 'on'}).status_code, 302)
        from models.manual_scan import ScanDefinition
        definition = self.db.session.query(ScanDefinition).one()
        html = self.client.get(f'{self.base}/{definition.id}/edit').get_data(as_text=True)
        self.assertIn('data-definition-zap-confirmed', html)
        self.assertIn('d_projmaint@test.com', html)

    def test_editing_keeps_the_stream_title_after_a_rename(self):
        from models.manual_scan import ScanDefinition
        self.login('d_projmaint')
        self.client.post(self.base + '/new', data=self.form())
        definition = self.db.session.query(ScanDefinition).one()
        response = self.client.post(f'{self.base}/{definition.id}/edit', data=self.form(
            name='renamed', expected_version=str(definition.version), opt_spider_minutes='9'))
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        definition = self.db.session.get(ScanDefinition, definition.id)
        self.assertEqual((definition.name, definition.options['stream_title'], definition.options['spider_minutes']),
                         ('renamed', 'DAST web-baseline', 9))

    def test_a_developer_cannot_open_or_post_the_form(self):
        self.login('d_dev')
        self.assertEqual(self.client.get(self.base + '/new', query_string={'scanner': 'ZAP'}).status_code, 403)
        self.assertEqual(self.client.post(self.base + '/new', data=self.form()).status_code, 403)
        self.assertEqual(self.count('scan_definition'), 0)


if __name__ == '__main__':
    unittest.main()
