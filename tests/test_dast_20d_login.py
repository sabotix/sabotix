"""DAST-20-D: a Product's scan logins (`n_dast_login`, migration 267), from the Hosts tab to the dispatched Job, against
PostgreSQL.

Plan: internal plan DAST-20 (section 3, part D of section 9); owner decisions DAST-20 Q1 (the host list's
writers) and Q4 a (bearer token: a scan client with client credentials, or a scan user with the password grant).

- migration 267 builds what the models build, a re-run writes nothing, and from the old shape it adds the table, its two
  indexes and `manual_scan_task.dast_auth`;
- rows: written by the Product's owner, an admin and a sec_admin (never a Product or Project maintainer, never another
  Product's owner); the host must be on the Product's or the installation's host list; the token endpoint is https on a
  listed host or the installation's Keycloak host; one name per Product whatever its case; the secret is a
  `system_setting` row `DAST_LOGIN_<id>_SECRET` (`is_secret`), never a column; replace, turn off/on and remove (with its
  secret) each commit with an audit row that names the login and its host;
- the definition's `login` option: a login of the Project's own Product, turned on, for exactly the target's host; the
  check address on the target's origin and only with a login;
- a run freezes the login's identity (never the secret), refuses an override to another host, and the dispatcher reads
  the row and its secret again: the attempt's Secret holds the login, the manifest mounts it into `scanner-zap` only, a
  login turned off since the queue fails the job; the Secret goes with the job's other Secrets;
- the callback keeps only a known `dast_auth` word; a refused login is its own sentence and stops the rail at Login;
- redaction: a known secret never appears in a page, the manifest, the job snapshot, an audit row, a log line or an API
  answer.
Not run on a laptop: the VM runs it.
"""
import json
import logging
import os
import sys
import unittest
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from tests import pg_support, sql_counter

SECRET = 'Kc-Secret-9f3b2d71e8a64c05-redaction-probe'
NEW_SECRET = 'Kc-Secret-second-5d1e0a6b-redaction-probe'
TARGET = 'https://app.example.com/'
TOKEN_URL = 'https://sso.example.com/realms/apps/protocol/openid-connect/token'
ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy@sha256:' + 'e' * 64
RUNNER_IMAGE = 'registry.example/scan-runner@sha256:' + 'b' * 64
RUN_SETTINGS = {'MANUAL_SCAN_ENABLED': 'true', 'MANUAL_SCAN_SCANNERS': 'Trivy,ZAP', 'MANUAL_SCAN_IMAGE__ZAP': ZAP_IMAGE,
                'MANUAL_SCAN_AGENT_IMAGE': RUNNER_IMAGE, 'MANUAL_SCAN_CALLBACK_BASE_URL': 'https://dash.example/',
                # OSS-01 P4h: the runner namespace has no default; dispatch refuses until it is set.
                'MANUAL_SCAN_NAMESPACE': 'scan-runner'}


class _Service:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)

    def get_strict(self, key, default=None):
        return self.values.get(key, default)


def _settings(**changes):
    from services import manual_scan_service as ms
    values = dict(RUN_SETTINGS, **changes)
    return ms.ManualScanSettings(service=_Service({k: v for k, v in values.items() if v is not None}))


class _FakeK8s:
    """Records the Secrets (with their data) and the Jobs dispatch writes, and the Secrets cleanup deletes."""

    def __init__(self):
        self.secrets, self.jobs, self.deleted = {}, [], []

    def available(self):
        return True

    def list_jobs(self, namespace=None, label_selector=None):
        return []

    def get_job(self, name, namespace=None):
        return None

    def apply_secret(self, name, data, namespace=None, labels=None, secret_type=None):
        self.secrets[name] = dict(data)

    def create_job(self, manifest):
        self.jobs.append(manifest)
        return manifest, False

    def delete_secret(self, name, namespace=None):
        self.deleted.append(name)
        return True


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.lines = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage())
        except Exception:                                               # noqa: BLE001 -- a broken record is not ours
            self.lines.append(str(record.msg))


# ---------------------------------------------------------------------------------------------------------------------
# Migration 267
# ---------------------------------------------------------------------------------------------------------------------

class Migration267Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True)

    def setUp(self):
        from models import db
        from services.migration_service import _migrate_267_dast_login
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db, self.migrate = db, _migrate_267_dast_login
        self.db.session.remove()
        self.migrate(self.app)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def shape(self):
        with self.db.engine.connect() as conn:
            columns = {name: (nullable, length) for name, nullable, length in conn.execute(text(
                "SELECT column_name, is_nullable, character_maximum_length FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND (table_name = 'n_dast_login' OR "
                "(table_name = 'manual_scan_task' AND column_name = 'dast_auth'))"))}
            indexes = {name: definition for name, definition
                       in pg_support.index_definitions(conn, 'n_dast_login').items()
                       if name in ('uq_n_dast_login_name', 'idx_n_dast_login_product_type')}
        return columns, indexes

    def test_the_built_schema_has_the_table_its_indexes_and_the_task_column(self):
        columns, indexes = self.shape()
        self.assertEqual(columns['dast_auth'], ('YES', 24))
        self.assertEqual(columns['product_type_id'][0], 'NO')
        self.assertEqual(columns['secret_setting_key'], ('YES', 160))
        self.assertNotIn('secret', columns)                       # the secret is never a column
        self.assertEqual(set(indexes), {'uq_n_dast_login_name', 'idx_n_dast_login_product_type'})
        self.assertIn('UNIQUE', indexes['uq_n_dast_login_name'])
        self.assertIn('lower', indexes['uq_n_dast_login_name'])

    def test_a_run_with_everything_in_place_writes_nothing(self):
        with sql_counter.statements(self.db.engine) as seen:
            changed = self.migrate(self.app)
        self.assertFalse(changed)
        writes = [s for s in seen if s.lstrip().upper().startswith(('ALTER', 'CREATE', 'DROP', 'INSERT', 'UPDATE',
                                                                     'DELETE')) or 'lock_timeout' in s]
        self.assertEqual(writes, [])

    def test_from_the_old_shape_it_adds_what_is_missing_once(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP TABLE IF EXISTS n_dast_login'))
            conn.execute(text('ALTER TABLE manual_scan_task DROP COLUMN IF EXISTS dast_auth'))
        columns, indexes = self.shape()
        self.assertEqual((columns, indexes), ({}, {}))
        self.assertTrue(self.migrate(self.app))
        self.assertFalse(self.migrate(self.app))
        columns, indexes = self.shape()
        self.assertIn('dast_auth', columns)
        self.assertEqual(set(indexes), {'uq_n_dast_login_name', 'idx_n_dast_login_product_type'})

    def test_it_is_listed_once_under_its_number(self):
        from services import migration_service
        import inspect
        source = inspect.getsource(migration_service)
        self.assertEqual(source.count("('267_dast_login',"), 1)
        self.assertEqual([line for line in source.splitlines() if "('267_" in line], ["        ('267_dast_login',"])


# ---------------------------------------------------------------------------------------------------------------------
# Rows, definitions, runs, pages
# ---------------------------------------------------------------------------------------------------------------------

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
            shop, other = NativeProduct(name='login-shop'), NativeProduct(name='login-other')
            db.session.add_all([shop, other])
            db.session.flush()
            web = NativeProject(name='login-web', prod_type_id=shop.id)
            elsewhere = NativeProject(name='login-elsewhere', prod_type_id=other.id)
            db.session.add_all([web, elsewhere])
            db.session.flush()
            env = NativeEnvironment(name='DAST Baseline', product_id=web.id)
            db.session.add(env)
            for user_id, role in (('l_admin', 'admin'), ('l_sec', 'sec_admin'), ('l_owner', 'user'),
                                  ('l_pmaint', 'user'), ('l_maint', 'user'), ('l_other_owner', 'user'),
                                  ('l_viewer', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.flush()
            db.session.add_all([
                NativeProductMember(product_type_id=shop.id, user_id='l_owner', access_level='owner'),
                NativeProductMember(product_type_id=shop.id, user_id='l_pmaint', access_level='maintainer'),
                NativeProductMember(product_type_id=other.id, user_id='l_other_owner', access_level='owner'),
                NativeProjectMember(product_id=web.id, user_id='l_maint', access_level='maintainer'),
                NativeProjectMember(product_id=web.id, user_id='l_viewer', access_level='developer'),
            ])
            cls.shop, cls.other, cls.web, cls.env = shop.id, other.id, web.id, env.id
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        for target in ('services.notification_service.NotificationService.schedule_scan_notification',
                       'services.ai_review_service.trigger_batch_ai_review'):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        with db.engine.begin() as conn:
            for statement in ('DELETE FROM manual_scan_active_slot', 'DELETE FROM manual_scan_log_archive',
                              'DELETE FROM manual_scan_report', 'DELETE FROM manual_scan_credential',
                              'DELETE FROM manual_scan_task', 'DELETE FROM manual_scan_job',
                              'DELETE FROM scan_definition_revision', 'DELETE FROM scan_definition',
                              'DELETE FROM n_dast_login', 'DELETE FROM n_dast_scan_host',
                              "DELETE FROM system_setting WHERE key LIKE 'DAST_LOGIN_%'",
                              "DELETE FROM audit_log WHERE action LIKE 'dast_%' OR action LIKE 'manual_scan%' "
                              "OR action LIKE 'scan_definition%'"):
                conn.execute(text(statement))
        from services import dast_login_service as logins
        from services import dast_scan_host_service as hosts
        from services import dast_scan_service as dast
        from services import manual_scan_service as ms
        from services import scan_definition_service as sds
        self.logins, self.hosts, self.dast, self.ms, self.sds = logins, hosts, dast, ms, sds
        self.settings = _settings()
        for host in ('app.example.com', 'sso.example.com', 'other.example.com'):
            hosts.add_host(db.session, self.user('l_owner'), product_type_id=self.shop, host=host)
        for host in ('app.example.com', 'sso.example.com'):
            hosts.add_host(db.session, self.user('l_other_owner'), product_type_id=self.other, host=host)
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def user(self, user_id):
        from models import User
        return self.db.session.get(User, user_id)

    def add(self, user='l_owner', product=None, **values):
        values.setdefault('name', 'shop-scan-client')
        values.setdefault('host', 'app.example.com')
        values.setdefault('kind', 'client_credentials')
        values.setdefault('token_url', TOKEN_URL)
        values.setdefault('client_id', 'dast-scanner')
        values.setdefault('secret', SECRET)
        return self.logins.add_login(self.db.session, self.user(user), product_type_id=product or self.shop,
                                     settings_service=_Service({}), **values)

    def define(self, name='web-auth', **options):
        options.setdefault('target_url', TARGET)
        return self.sds.create_definition(self.db.session, self.user('l_maint'), project_id=self.web, name=name,
                                          scanner='ZAP', environment_id=self.env, options=options)

    def enqueue(self, definition, override=None):
        from models.native import NativeEnvironment
        return self.dast.prepare_and_enqueue_dast(
            self.db.session, self.db.session.get(NativeEnvironment, self.env), definition, override_url=override,
            user=self.user('l_maint'), settings=self.settings, requested_by=self.user('l_maint'),
            audit_action='manual_scan_enqueued', audit_actor=self.user('l_maint'))

    def stored_secret(self, login_id):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        return self.db.session.get(SystemSetting, self.logins.secret_key_for(login_id))

    def audits(self, prefix='dast_login'):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return (self.db.session.query(AuditLog).filter(AuditLog.action.like(f'{prefix}%'))
                .order_by(AuditLog.id).all())

    def login_as(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    def store_run_settings(self):
        from services.settings_service import SettingsService
        service = SettingsService()
        for key, value in RUN_SETTINGS.items():
            service.set(key, value)
        self.addCleanup(self._clear_settings)

    def _clear_settings(self):
        with self.app.app_context():
            with self.db.engine.begin() as conn:
                conn.execute(text('DELETE FROM system_setting WHERE key = ANY(:keys)'), {'keys': list(RUN_SETTINGS)})


class RowsTest(_Base):

    def test_the_host_lists_writers_add_a_login_and_nobody_else(self):
        for index, user_id in enumerate(('l_owner', 'l_admin', 'l_sec')):
            with self.subTest(user=user_id):
                row = self.add(user=user_id, name=f'login-{index}')
                self.assertEqual(row.host, 'app.example.com')
        for user_id in ('l_pmaint', 'l_maint', 'l_other_owner', 'l_viewer'):
            with self.subTest(user=user_id):
                with self.assertRaises(self.logins.DastLoginForbidden):
                    self.add(user=user_id, name=f'refused-{user_id}')
        self.assertEqual(len(self.logins.list_rows(self.db.session, self.shop)), 3)

    def test_the_secret_lives_in_a_secret_setting_never_in_the_row(self):
        row = self.add()
        stored = self.stored_secret(row.id)
        self.assertEqual((stored.value, stored.is_secret), (SECRET, True))
        self.assertEqual(row.secret_setting_key, f'DAST_LOGIN_{row.id}_SECRET')
        values = self.db.session.execute(text('SELECT * FROM n_dast_login WHERE id = :id'), {'id': row.id}).one()
        self.assertNotIn(SECRET, json.dumps([str(value) for value in values]))
        from services.setting_key_policy import OWN_EDITOR, listed_in
        self.assertTrue(listed_in(row.secret_setting_key, OWN_EDITOR))   # the settings form refuses it

    def test_the_host_must_be_listed_and_the_token_endpoint_https_on_a_listed_or_keycloak_host(self):
        refusals = {
            'unlisted': dict(host='unlisted.example.com'),
            'ip': dict(host='10.0.0.1'),
            'wildcard': dict(host='*.example.com'),
            'http endpoint': dict(token_url='http://sso.example.com/token'),
            'unlisted endpoint': dict(token_url='https://idp.elsewhere.example/token'),
            'ip endpoint': dict(token_url='https://127.0.0.1/token'),
            'no user': dict(kind='password', username=''),
            'bad kind': dict(kind='implicit'),
            'empty secret': dict(secret='   '),
            'secret with a line break': dict(secret='abc\ndef'),
            'bad scope': dict(scope='openid "x"'),
        }
        for label, values in refusals.items():
            with self.subTest(label):
                with self.assertRaises(self.logins.DastLoginError):
                    self.add(name=f'n-{len(label)}', **values)
        # The installation's Keycloak host counts as a token endpoint even when it is not on the list.
        row = self.logins.add_login(self.db.session, self.user('l_owner'), product_type_id=self.shop, name='kc',
                                    host='app.example.com', kind='password', token_url='https://kc.corp.example/t',
                                    client_id='public-scan', username='dast-scan@corp.example', secret=SECRET,
                                    settings_service=_Service({'KEYCLOAK_URL': 'https://KC.corp.example/auth'}))
        self.assertEqual((row.kind, row.username), ('password', 'dast-scan@corp.example'))
        self.assertEqual(self.db.session.execute(text('SELECT count(*) FROM n_dast_login')).scalar(), 1)

    def test_one_name_per_product_whatever_its_case(self):
        self.add(name='Shop')
        with self.assertRaises(self.logins.DastLoginConflict):
            self.add(name='shop')
        self.add(user='l_other_owner', product=self.other, name='shop')    # another Product may use it

    def test_replace_toggle_and_remove_are_audited_and_remove_takes_the_secret(self):
        row = self.add()
        login_id = row.id
        self.logins.replace_secret(self.db.session, self.user('l_owner'), self.shop, login_id, NEW_SECRET)
        self.assertEqual(self.stored_secret(login_id).value, NEW_SECRET)
        self.logins.set_disabled(self.db.session, self.user('l_sec'), self.shop, login_id, True)
        self.logins.set_disabled(self.db.session, self.user('l_sec'), self.shop, login_id, True)   # no change
        self.logins.set_disabled(self.db.session, self.user('l_admin'), self.shop, login_id, False)
        with self.assertRaises(self.logins.DastLoginNotFound):
            self.logins.remove_login(self.db.session, self.user('l_other_owner'), self.other, login_id)
        self.logins.remove_login(self.db.session, self.user('l_owner'), self.shop, login_id)
        self.assertIsNone(self.stored_secret(login_id))
        actions = [row.action for row in self.audits()]
        self.assertEqual(actions, ['dast_login_added', 'dast_login_secret_replaced', 'dast_login_disabled',
                                   'dast_login_enabled', 'dast_login_removed'])
        for audit in self.audits():
            self.assertIn('shop-scan-client', audit.detail)
            self.assertIn('app.example.com', audit.detail)
            self.assertNotIn(SECRET, audit.detail)
            self.assertNotIn(NEW_SECRET, audit.detail)


class DefinitionAndRunTest(_Base):

    def test_a_definition_keeps_only_its_products_login_for_its_own_host(self):
        login = self.add()
        other_host = self.add(name='other-host', host='other.example.com')
        foreign = self.add(user='l_other_owner', product=self.other, name='foreign')
        definition = self.define(login=str(login.id), auth_check_url='https://app.example.com/api/me')
        self.assertEqual(definition.options['login'], login.id)
        for label, options in (('another host', dict(login=other_host.id)),
                               ('another product', dict(login=foreign.id)),
                               ('not a number', dict(login='abc')),
                               ('check off the origin', dict(login=login.id,
                                                            auth_check_url='https://other.example.com/me')),
                               ('check on another port', dict(login=login.id,
                                                             auth_check_url='https://app.example.com:8443/me')),
                               ('check without a login', dict(auth_check_url='https://app.example.com/api/me'))):
            with self.subTest(label):
                with self.assertRaises(self.sds.ScanDefinitionError):
                    self.define(name=f'refused-{len(label)}', **options)
        self.logins.set_disabled(self.db.session, self.user('l_owner'), self.shop, login.id, True)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.define(name='disabled-login', login=login.id)

    def test_a_run_freezes_the_identity_and_refuses_another_host(self):
        login = self.add()
        definition = self.define(login=login.id, auth_check_url='https://app.example.com/api/me')
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.enqueue(definition, override='https://other.example.com/')
        job = self.enqueue(definition, override='https://app.example.com/admin')       # same host, another path
        snapshot = job.config_snapshot
        self.assertEqual(snapshot['dast_login'], {'id': login.id, 'name': 'shop-scan-client',
                                                  'host': 'app.example.com', 'kind': 'client_credentials'})
        self.assertEqual(snapshot['zap_auth_check_url'], 'https://app.example.com/api/me')
        self.assertNotIn(SECRET, json.dumps(snapshot, default=str))
        enqueued = self.audits('manual_scan_enqueued')[-1]
        self.assertIn('signs in with DAST login shop-scan-client', enqueued.detail)
        self.assertNotIn(SECRET, enqueued.detail)

    def test_dispatch_writes_the_login_secret_mounted_into_scanner_zap_only(self):
        from services import k8s_scan_job_service as k8s
        from services import scan_runner_service as runner
        login = self.add()
        job = self.enqueue(self.define(login=login.id, auth_check_url='https://app.example.com/api/me'))
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertTrue(result['dispatched'], result)
        name = k8s.dast_login_secret_name(job.id, 1)
        self.assertEqual(sorted(client.secrets), sorted([k8s.callback_secret_name(job.id, 1), name]))
        self.assertEqual(client.secrets[name], {'kind': 'client_credentials', 'token_url': TOKEN_URL,
                                                'client_id': 'dast-scanner', 'secret': SECRET})
        manifest = client.jobs[0]
        self.assertNotIn(SECRET, json.dumps(manifest))
        spec = manifest['spec']['template']['spec']
        mounted = {c['name'] for c in spec['initContainers'] + spec['containers']
                   if any(m['name'] == k8s.DAST_LOGIN_VOLUME for m in c.get('volumeMounts') or [])}
        self.assertEqual(mounted, {'scanner-zap'})
        self.assertEqual(k8s.admission_violations(manifest, zap_image_ref=ZAP_IMAGE, dast_login_secret=name), [])
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.config_snapshot['dast_login_secret'], name)
        self.assertNotIn(SECRET, json.dumps(job.config_snapshot, default=str))
        # The Secret goes with the job's other Secrets.
        job.status = self.ms.SUCCEEDED
        self.db.session.commit()
        self.assertTrue(runner.delete_dast_login_secrets(self.db.session, job, client=client, settings=self.settings))
        self.assertIn(name, client.deleted)
        cleaned = runner.cleanup_job_resources(self.db.session, job, client=client, settings=self.settings)
        self.assertIn(name, cleaned)

    def test_a_parked_failed_job_loses_its_login_secret_at_the_next_cleanup_pass(self):
        # DAST-20-D-F1 (mscan): a refused login parks the job in `failed` (a retry may follow); neither the reconcile
        # pass nor the terminal cleanup read it, so the login Secret waited 5 to 6 minutes for the retry.
        from services import k8s_scan_job_service as k8s
        from services import scan_runner_service as runner
        login = self.add()
        job = self.enqueue(self.define(login=login.id))
        client = _FakeK8s()
        self.assertTrue(runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                            base_url='https://dash.example')['dispatched'])
        job = self.db.session.get(type(job), job.id)
        job.status = self.ms.FAILED
        self.db.session.commit()
        runner.cleanup_expired_terminal_secrets(self.db.session, settings=self.settings, client=client)
        first = k8s.dast_login_secret_name(job.id, 1)
        self.assertEqual(client.deleted, [first])          # the login only: the callback Secret stays
        job = self.db.session.get(type(job), job.id)
        self.assertTrue(job.config_snapshot.get(runner.DAST_LOGIN_SECRET_DELETED_KEY))
        runner.cleanup_expired_terminal_secrets(self.db.session, settings=self.settings, client=client)
        self.assertEqual(client.deleted, [first])          # asked once

    def test_a_running_job_keeps_its_login_secret_through_the_cleanup_pass(self):
        from services import scan_runner_service as runner
        login = self.add()
        job = self.enqueue(self.define(login=login.id))
        client = _FakeK8s()
        self.assertTrue(runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                            base_url='https://dash.example')['dispatched'])
        runner.cleanup_expired_terminal_secrets(self.db.session, settings=self.settings, client=client)
        self.assertEqual(client.deleted, [])

    def test_a_login_turned_off_or_moved_since_the_queue_fails_the_dispatch(self):
        from services import scan_runner_service as runner
        login = self.add()
        job = self.enqueue(self.define(login=login.id))
        self.logins.set_disabled(self.db.session, self.user('l_owner'), self.shop, login.id, True)
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertFalse(result['dispatched'])
        self.assertEqual(client.jobs, [])
        self.assertEqual(list(client.secrets), [])
        job = self.db.session.get(type(job), job.id)
        self.assertIn('shop-scan-client', job.error)
        self.assertNotIn(SECRET, job.error)

    def test_a_job_without_a_login_dispatches_as_before(self):
        from services import k8s_scan_job_service as k8s
        from services import scan_runner_service as runner
        job = self.enqueue(self.define())
        self.assertNotIn('dast_login', job.config_snapshot)
        client = _FakeK8s()
        self.assertTrue(runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                            base_url='https://dash.example')['dispatched'])
        self.assertEqual(list(client.secrets), [k8s.callback_secret_name(job.id, 1)])
        volumes = [v['name'] for v in client.jobs[0]['spec']['template']['spec']['volumes']]
        self.assertNotIn(k8s.DAST_LOGIN_VOLUME, volumes)

    def test_the_callback_keeps_a_known_word_and_a_refused_login_has_its_own_sentence(self):
        from services import manual_scan_callback_service as callback
        from services import scan_live_service as live
        job, raw = self.started_job()
        task = job.tasks[0]
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=78,
                               scanner_error='the identity provider refused the scan login; ZAP was not started',
                               dast_auth='grant_refused', settings=self.settings)
        self.db.session.refresh(task)
        self.assertEqual((task.status, task.exit_code, task.dast_auth), ('failed', 78, 'grant_refused'))
        self.assertIn('identity provider refused the scan login', task.error)
        self.assertNotIn('did not answer from the scan runner within two minutes', task.error)
        stage = {'state': 'failed', 'exit_code': 78}
        rows = live._zap_substages(self.db.session, job, stage, True)
        self.assertEqual([(r['key'], r['state']) for r in rows],
                         [('reachability', 'succeeded'), ('login', 'failed'), ('scan', 'skipped'),
                          ('report', 'skipped')])

    def test_an_unknown_auth_word_is_dropped_and_the_usual_78_sentence_stays(self):
        from services import manual_scan_callback_service as callback
        job, raw = self.started_job()
        task = job.tasks[0]
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=78,
                               dast_auth='Bearer abc.def', settings=self.settings)
        self.db.session.refresh(task)
        self.assertIsNone(task.dast_auth)
        self.assertIn('did not answer', task.error)

    def started_job(self):
        """A queued DAST job with a login moved to what dispatch leaves: attempt 1, running, a callback credential."""
        login = self.add()
        job = self.enqueue(self.define(login=login.id))
        job = self.db.session.get(type(job), job.id)
        job.attempt, job.status = 1, self.ms.RUNNING
        for task in job.tasks:
            task.attempt, task.status = 1, 'running'
        self.db.session.commit()
        _, raw = self.ms.issue_callback_credential(self.db.session, job, settings=self.settings, commit=True)
        return job, raw


class PagesAndRedactionTest(_Base):

    def test_the_hosts_tab_lists_logins_and_only_the_writers_get_the_forms(self):
        self.add()
        url = f'/product/{self.shop}/dast-routing'
        for user_id, writer in (('l_viewer', False), ('l_pmaint', False), ('l_owner', True), ('l_sec', True),
                                ('l_admin', True)):
            with self.subTest(user=user_id):
                self.login_as(user_id)
                response = self.client.get(url, query_string={'tab': 'hosts'})
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn('data-dast-logins-card', html)
                self.assertIn('shop-scan-client', html)
                self.assertIn('dast-scanner', html)
                self.assertNotIn(SECRET, html)
                self.assertNotIn('/realms/apps/protocol', html)        # the endpoint's path stays off the page
                self.assertEqual('data-dast-login-form' in html, writer)
                self.assertEqual('data-dast-login-remove' in html, writer)

    def test_the_routes_add_replace_toggle_and_remove_with_the_right_people(self):
        url = f'/product/{self.shop}/dast-routing/logins'
        form = {'name': 'via-page', 'host': 'app.example.com', 'kind': 'client_credentials', 'token_url': TOKEN_URL,
                'client_id': 'dast-scanner', 'secret': SECRET}
        self.login_as('l_pmaint')
        self.assertEqual(self.client.post(url, data=form).status_code, 403)
        self.login_as('l_owner')
        response = self.client.post(url, data=form, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(SECRET, response.get_data(as_text=True))
        row = self.logins.list_rows(self.db.session, self.shop)[0]
        response = self.client.post(f'{url}/{row.id}/secret', data={'secret': NEW_SECRET}, follow_redirects=True)
        self.assertNotIn(NEW_SECRET, response.get_data(as_text=True))
        self.assertEqual(self.stored_secret(row.id).value, NEW_SECRET)
        self.client.post(f'{url}/{row.id}/toggle')
        self.db.session.expire_all()
        self.assertIsNotNone(self.logins.get_row(self.db.session, row.id).disabled_at)
        self.login_as('l_other_owner')
        self.assertEqual(self.client.post(f'/product/{self.other}/dast-routing/logins/{row.id}/remove').status_code,
                         404)
        self.login_as('l_owner')
        self.client.post(f'{url}/{row.id}/remove')
        self.assertEqual(self.logins.list_rows(self.db.session, self.shop), [])
        self.assertIsNone(self.stored_secret(row.id))

    def test_a_known_secret_never_reaches_a_page_the_manifest_the_snapshot_an_audit_row_a_log_or_the_api(self):
        from services import scan_runner_service as runner
        self.store_run_settings()
        # Every logger of the application's own code at DEBUG (not SQLAlchemy's: its echo of bound parameters is the
        # driver's, off in every deployment, and would show the INSERT of the setting itself).
        capture = _Capture()
        for name in ('services', 'routes', 'utils', 'models', 'app', self.app.logger.name):
            logger = logging.getLogger(name)
            self.addCleanup(logger.setLevel, logger.level)
            self.addCleanup(logger.removeHandler, capture)
            logger.setLevel(logging.DEBUG)
            logger.addHandler(capture)
        login = self.add()
        self.logins.replace_secret(self.db.session, self.user('l_owner'), self.shop, login.id, NEW_SECRET)
        definition = self.define(login=login.id, auth_check_url='https://app.example.com/api/me')
        job = self.enqueue(definition)
        client = _FakeK8s()
        self.assertTrue(runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                            base_url='https://dash.example')['dispatched'])
        # The one place the secret goes: the attempt's Secret.
        self.assertIn(NEW_SECRET, json.dumps(client.secrets))
        seen = {'manifest': json.dumps(client.jobs)}
        job = self.db.session.get(type(job), job.id)
        seen['snapshot'] = json.dumps(job.config_snapshot, default=str)
        seen['api'] = json.dumps(self.dast.api_view(self.ms.job_summary(job, settings=self.settings), job),
                                 default=str)
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        seen['audit'] = json.dumps([[row.action, row.detail] for row in self.db.session.query(AuditLog).all()],
                                   default=str)
        pages = {'hosts tab': f'/product/{self.shop}/dast-routing?tab=hosts',
                 'definition form': f'/project/{self.web}/scan-definitions/{definition.id}/edit',
                 'definitions list': f'/project/{self.web}/scan-definitions',
                 'run page': f'/scans/dast/run?definition_id={definition.id}',
                 'scan page': f'/scans/{job.id}', 'live': f'/scans/{job.id}/live.json'}
        self.login_as('l_admin')
        for label, path in pages.items():
            response = self.client.get(path)
            self.assertIn(response.status_code, (200, 302), (label, path))
            seen[label] = response.get_data(as_text=True)
        seen['log'] = '\n'.join(capture.lines)
        for label, body in seen.items():
            with self.subTest(where=label):
                self.assertNotIn(SECRET, body)
                self.assertNotIn(NEW_SECRET, body)
        self.assertIn('shop-scan-client', seen['scan page'])
        self.assertIn('data-dast-login=', seen['scan page'])


class RefusedLoginNoRetryTest(_Base):
    """DAST-20-D-F2 (owner decision): a refused login is not retried (the same login fails the same way and a password
    grant costs a second failed login at the identity provider); `grant_failed` keeps its one budgeted retry."""

    counter = 0

    def started_job(self):
        type(self).counter += 1
        login = self.add(name=f'retry-login-{self.counter}')
        job = self.enqueue(self.define(name=f'retry-def-{self.counter}', login=login.id))
        job = self.db.session.get(type(job), job.id)
        job.attempt, job.status = 1, self.ms.RUNNING
        for task in job.tasks:
            task.attempt, task.status = 1, 'running'
        self.db.session.commit()
        _, raw = self.ms.issue_callback_credential(self.db.session, job, settings=self.settings, commit=True)
        return job, raw

    def deliver(self, job, raw, word):
        from services import manual_scan_callback_service as callback
        callback.ingest_report(self.db.session, job_id=job.id, task_id=job.tasks[0].id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=78,
                               scanner_error='the scan login failed; ZAP was not started', dast_auth=word,
                               settings=self.settings)
        self.db.session.refresh(job)

    def test_a_refused_login_ends_in_dead_letter_at_once_and_the_page_says_why(self):
        for word in self.logins.AUTH_NO_RETRY:
            with self.subTest(word=word):
                job, raw = self.started_job()
                self.deliver(job, raw, word)
                self.assertEqual(job.status, self.ms.DEAD_LETTER)
                self.assertFalse(self.ms.retry_available(job))
                self.assertIsNotNone(job.finished_at)
                msgids = [item['msgid'] for item in job.error_i18n]
                self.assertEqual(msgids, [str(self.logins.AUTH_FAILURES[word]), str(self.logins.NO_RETRY_SENTENCE)])
                self.assertIn('was not retried', job.error)
                self.login_as('l_admin')
                html = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
                self.assertIn('This scan was not retried', html)

    def deliver_refused_document(self, job, raw, sentence):
        from services import manual_scan_callback_service as callback
        callback.ingest_report(self.db.session, job_id=job.id, task_id=job.tasks[0].id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=79,
                               scanner_error=sentence, settings=self.settings)
        self.db.session.refresh(job)

    def test_a_refused_api_document_ends_in_dead_letter_at_once_and_the_page_says_why(self):
        # DAST-20-E follow-up: run-scanner's exit 79 is deterministic (the same document is refused again), so it takes
        # the refused login's path: dead letter at once, the task's own sentences, then why there was no retry.
        from services import dast_api_spec
        for sentence in (str(dast_api_spec.NOTHING_TO_SCAN), str(dast_api_spec.SERVERS_REFUSED)):
            with self.subTest(sentence=sentence[:30]):
                job, raw = self.started_job()
                self.deliver_refused_document(job, raw, sentence)
                self.assertEqual(job.status, self.ms.DEAD_LETTER)
                self.assertFalse(self.ms.retry_available(job))
                self.assertIsNotNone(job.finished_at)
                msgids = [item['msgid'] for item in job.error_i18n]
                self.assertEqual(msgids[-1], dast_api_spec.NO_RETRY_SENTENCE)
                self.assertIn(self.diagnostics_79(), msgids)
                self.assertIn('was not retried', job.error)
                self.login_as('l_admin')
                html = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
                self.assertIn('the same document would be refused again', html)

    def diagnostics_79(self):
        from services import scan_diagnostics_service as diagnostics
        return diagnostics.ZAP_EXIT_CODES[79]

    def test_an_api_document_address_that_did_not_answer_keeps_its_retry(self):
        job, raw = self.started_job()
        self.deliver_refused_document(
            job, raw, 'The API document address did not answer with the document (a redirect is not followed).')
        self.assertEqual(job.status, self.ms.FAILED)
        self.assertTrue(self.ms.retry_available(job))
        self.assertNotIn('was not retried', job.error or '')

    def test_a_parked_job_with_a_refused_document_is_not_dispatched_again(self):
        from services import scan_runner_service as runner
        job, _ = self.started_job()
        task = job.tasks[0]
        task.status, task.exit_code = 'failed', 79
        job.status = self.ms.FAILED
        self.db.session.commit()
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertFalse(result['dispatched'])
        self.assertEqual((client.jobs, client.secrets), ([], {}))
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.status, self.ms.DEAD_LETTER)
        self.assertIn('was not retried', job.error)

    def test_a_login_that_gave_no_token_keeps_its_retry(self):
        job, raw = self.started_job()
        self.deliver(job, raw, 'grant_failed')
        self.assertEqual(job.status, self.ms.FAILED)
        self.assertTrue(self.ms.retry_available(job))
        self.assertNotIn('was not retried', job.error or '')

    def test_another_failure_of_a_zap_task_keeps_its_retry(self):
        job, raw = self.started_job()
        self.deliver(job, raw, None)
        self.assertEqual(job.status, self.ms.FAILED)
        self.assertTrue(self.ms.retry_available(job))

    def test_a_parked_job_with_a_refused_login_is_not_dispatched_again(self):
        from services import scan_runner_service as runner
        job, _ = self.started_job()
        task = job.tasks[0]
        task.status, task.exit_code, task.dast_auth = 'failed', 78, 'grant_refused'
        job.status = self.ms.FAILED
        self.db.session.commit()
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertFalse(result['dispatched'])
        self.assertEqual((client.jobs, client.secrets), ([], {}))
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.status, self.ms.DEAD_LETTER)
        self.assertIn('was not retried', job.error)

    def test_a_parked_job_that_got_no_token_is_dispatched_again(self):
        from services import scan_runner_service as runner
        job, _ = self.started_job()
        task = job.tasks[0]
        task.status, task.exit_code, task.dast_auth = 'failed', 78, 'grant_failed'
        job.status = self.ms.FAILED
        self.db.session.commit()
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.db.session.get(type(job), job.id).attempt, 2)

    def test_each_reason_has_its_own_authenticated_line_and_no_token_is_not_a_refusal(self):
        lines = {'grant_refused': 'Authenticated: no. The identity provider refused the login.',
                 'grant_failed': 'Authenticated: no. The identity provider gave no token.',
                 'target_refused': 'Authenticated: no. The target did not accept the login.',
                 'login_missing': 'Authenticated: no. The login did not reach the scan.'}
        self.login_as('l_admin')
        for word, line in lines.items():
            with self.subTest(word=word):
                job, raw = self.started_job()
                self.deliver(job, raw, word)
                html = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
                self.assertIn(line, html)
                self.assertIn(f'data-dast-login="{word}"', html)
                for other_word, other in lines.items():
                    if other_word != word:
                        self.assertNotIn(other, html)

    def test_the_rail_shows_the_scans_exit_code_not_the_containers_zero(self):
        from services import scan_live_service as live
        job, raw = self.started_job()
        self.deliver(job, raw, 'grant_refused')
        task = job.tasks[0]
        pod = {'phase': 'terminated', 'started_at': None, 'finished_at': None, 'exit_code': 0, 'reason': 'Completed'}
        stage = live._scanner_stage(job, task, dict(pod), None, True)
        self.assertEqual((stage['state'], stage['exit_code']), ('failed', 78))
        task.exit_code = None                       # no recorded scan exit: no container code either
        self.assertIsNone(live._scanner_stage(job, task, dict(pod), None, True)['exit_code'])
        self.assertEqual(live._scanner_stage(job, task, None, None, True)['exit_code'], None)

    def test_a_login_turned_off_before_dispatch_fails_on_the_login_step(self):
        from services import scan_live_service as live
        from services import scan_runner_service as runner
        login = self.add(name='retry-login-off')
        job = self.enqueue(self.define(name='retry-def-off', login=login.id))
        self.logins.set_disabled(self.db.session, self.user('l_owner'), self.shop, login.id, True)
        runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=_FakeK8s(),
                            base_url='https://dash.example')
        job = self.db.session.get(type(job), job.id)
        self.assertTrue(self.logins.failed_before_the_pod(job.tasks[0]))
        rows = live._zap_substages(self.db.session, job, {'state': 'failed', 'exit_code': None}, True)
        self.assertEqual([(r['key'], r['state']) for r in rows],
                         [('reachability', 'skipped'), ('login', 'failed'), ('scan', 'skipped'),
                          ('report', 'skipped')])
        # The same for a login whose secret was removed since the queue.
        from models.dashboard import SystemSetting
        other = self.add(name='retry-login-unset')
        job = self.enqueue(self.define(name='retry-def-unset', login=other.id))
        self.db.session.query(SystemSetting).filter_by(key=self.logins.secret_key_for(other.id)).delete()
        self.db.session.commit()
        runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=_FakeK8s(),
                            base_url='https://dash.example')
        job = self.db.session.get(type(job), job.id)
        self.assertIn('is not set', job.tasks[0].error)
        self.assertTrue(self.logins.failed_before_the_pod(job.tasks[0]))
        rows = live._zap_substages(self.db.session, job, {'state': 'failed', 'exit_code': None}, True)
        self.assertEqual(rows[1]['key'], 'login')
        self.assertEqual(rows[1]['state'], 'failed')

    def test_the_new_sentences_survive_the_redaction(self):
        from services.scan_log_service import redact_log
        for sentence in (self.logins.NO_RETRY_SENTENCE, self.logins.LOGIN_GONE_SENTENCE % {'name': 'x'},
                         self.logins.LOGIN_SECRET_UNSET_SENTENCE % {'name': 'x'}):
            with self.subTest(sentence=str(sentence)[:30]):
                self.assertEqual(redact_log(str(sentence)), str(sentence))


class RefusalSentencesSurviveTheRedactionTest(unittest.TestCase):
    """DAST-20-D-F1 (mscan): the scan page's stage reason goes through `redact_log`, whose `token <credential>` shape
    turned "The token endpoint refused the scan login" into "The token [REDACTED] refused". Every refusal sentence,
    the stored one and the runner's own, reads the same after the page's and the log's masking."""

    def test_every_auth_failure_sentence_is_unchanged_by_redact_log(self):
        from services import dast_login_service as logins
        from services.scan_log_service import redact_log
        for state, sentence in logins.AUTH_FAILURES.items():
            with self.subTest(state=state):
                self.assertEqual(redact_log(str(sentence)), str(sentence))

    def test_every_runner_auth_sentence_is_unchanged_by_the_runner_redaction(self):
        import importlib.util
        from services.scan_log_service import redact_log
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'scan-runner', 'runner.py')
        spec = importlib.util.spec_from_file_location('scan_runner_dast_20d_f1', path)
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        for state, sentence in runner.ZAP_AUTH_SENTENCES.items():
            with self.subTest(state=state):
                self.assertEqual(runner.redact(sentence), sentence)
                self.assertEqual(redact_log(sentence), sentence)


if __name__ == '__main__':
    unittest.main()
