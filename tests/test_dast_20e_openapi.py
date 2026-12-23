"""DAST-20-E: API scans of a ZAP definition from an OpenAPI document, from the definition to the routing source, against
PostgreSQL.

Plan: internal plan DAST-20, section 4 and part E of section 9.

- migration 268 builds what the model builds (`manual_scan_job.dast_api_document`, nullable TEXT), a re-run writes
  nothing, and from the old shape it adds the column once;
- the document check (`dast_api_spec.check_document`): one OpenAPI 3 or Swagger 2.0 document, at most
  `DOCUMENT_MAX_BYTES`, no `$ref` to another file, every absolute server address (root, path, operation; Swagger's host
  and schemes) on the target's scheme, host and port, the methods beyond GET counted;
- the definition's options: no source drops every API option (a web definition is stored as before); an address must be
  on the target's origin; a repository source needs a relative .json/.yaml path, a ref and a Project whose repository
  can be read; `api_writes` (operations that change data) needs the active confirmation and the host row's
  `active_allowed`, like active mode;
- a run: a repository document is read at enqueue at one commit through the connection's reader, checked (servers,
  operations counted, none refused for its method) and frozen on the job with its read-operation count; an address is
  frozen only; an override to another host is refused; the audit row names the document;
- dispatch writes the attempt's ConfigMap (mounted into scanner-zap only) and records its name; the pod's end, a parked
  job and the terminal cleanup delete it; a job without a document fails with a sentence;
- after a completed run the scanned document (artifact-only `zap_api_spec`) is a DAST routing source with
  `origin='scan'` and the job's Project; the same content again is "already loaded"; a failed run stores nothing;
- the scan page and the run page show the mode and the document source; the rail stops at the Document step on exit 79.
Not run on a laptop: the VM runs it.
"""
import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from tests import pg_support, sql_counter

TARGET = 'https://api.example.com/'
ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy@sha256:' + 'e' * 64
RUNNER_IMAGE = 'registry.example/scan-runner@sha256:' + 'b' * 64
RUN_SETTINGS = {'MANUAL_SCAN_ENABLED': 'true', 'MANUAL_SCAN_SCANNERS': 'Trivy,ZAP', 'MANUAL_SCAN_IMAGE__ZAP': ZAP_IMAGE,
                'MANUAL_SCAN_AGENT_IMAGE': RUNNER_IMAGE, 'MANUAL_SCAN_CALLBACK_BASE_URL': 'https://dash.example/',
                # OSS-01 P4h: the runner namespace has no default; dispatch refuses until it is set.
                'MANUAL_SCAN_NAMESPACE': 'scan-runner'}
SHA = 'a' * 40
REPO = {'host': 'gitlab.example.com', 'project_path': 'shop/api', 'connection_id': 1}


def _doc(**changes):
    document = {'openapi': '3.0.3', 'info': {'title': 'Pets'}, 'servers': [{'url': 'https://api.example.com/v1'}],
                'paths': {'/pets': {'get': {}}, '/pets/{id}': {'get': {}}}}
    document.update(changes)
    return json.dumps(document).encode()


WRITES_DOC = _doc(paths={'/pets': {'get': {}, 'post': {}}, '/pets/{id}': {'put': {}, 'delete': {}}})
ONLY_WRITES_DOC = _doc(paths={'/pets': {'post': {}}, '/pets/{id}': {'put': {}, 'delete': {}}})
YAML_DOC = b'openapi: 3.0.3\ninfo: {title: Pets}\nservers:\n  - url: /v1\npaths:\n  /pets:\n    get: {}\n'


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


class _Reader:
    """The connection's file reader: `files` by path, `main` and `v1` resolve to SHA."""

    def __init__(self, files):
        self.files, self.calls = files, []

    def resolve_ref(self, repository, ref):
        self.calls.append(('ref', repository, ref))
        return SHA if ref in ('main', 'v1') else None

    def get_file(self, repository, path, sha):
        self.calls.append(('file', repository, path, sha))
        return self.files.get(path)


class _FakeK8s:
    def __init__(self):
        self.secrets, self.config_maps, self.jobs, self.deleted = {}, {}, [], []

    def available(self):
        return True

    def list_jobs(self, namespace=None, label_selector=None):
        return []

    def get_job(self, name, namespace=None):
        return None

    def apply_secret(self, name, data, namespace=None, labels=None, secret_type=None):
        self.secrets[name] = dict(data)

    def apply_config_map(self, name, data, namespace=None, labels=None):
        self.config_maps[name] = dict(data)

    def create_job(self, manifest):
        self.jobs.append(manifest)
        return manifest, False

    def delete_secret(self, name, namespace=None):
        self.deleted.append(name)
        return True

    def delete_config_map(self, name, namespace=None):
        self.deleted.append(name)
        return True


# ---------------------------------------------------------------------------------------------------------------------
# Migration 268
# ---------------------------------------------------------------------------------------------------------------------

class Migration268Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True)

    def setUp(self):
        from models import db
        from services.migration_service import _migrate_268_manual_scan_job_dast_api_document
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db, self.migrate = db, _migrate_268_manual_scan_job_dast_api_document
        self.db.session.remove()
        self.migrate(self.app)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def column(self):
        with self.db.engine.connect() as conn:
            return conn.execute(text(
                "SELECT data_type, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'manual_scan_job' "
                "AND column_name = 'dast_api_document'")).first()

    def test_the_built_schema_has_the_nullable_text_column(self):
        self.assertEqual(tuple(self.column()), ('text', 'YES', None))

    def test_a_run_with_the_column_in_place_writes_nothing(self):
        with sql_counter.statements(self.db.engine) as seen:
            changed = self.migrate(self.app)
        self.assertFalse(changed)
        writes = [s for s in seen if s.lstrip().upper().startswith(('ALTER', 'CREATE', 'DROP', 'INSERT', 'UPDATE',
                                                                     'DELETE')) or 'lock_timeout' in s]
        self.assertEqual(writes, [])

    def test_from_the_old_shape_it_adds_the_column_once(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE manual_scan_job DROP COLUMN IF EXISTS dast_api_document'))
        self.assertIsNone(self.column())
        self.assertTrue(self.migrate(self.app))
        self.assertFalse(self.migrate(self.app))
        self.assertEqual(tuple(self.column()), ('text', 'YES', None))

    def test_it_is_listed_once_under_its_number(self):
        import inspect
        from services import migration_service
        source = inspect.getsource(migration_service)
        self.assertEqual([line for line in source.splitlines() if "('268_" in line],
                         ["        ('268_manual_scan_job_dast_api_document',"])


# ---------------------------------------------------------------------------------------------------------------------
# The rest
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
            from models.native import NativeEnvironment, NativeProduct, NativeProductMember, NativeProject, \
                NativeProjectMember
            shop = NativeProduct(name='api-shop')
            db.session.add(shop)
            db.session.flush()
            web = NativeProject(name='api-web', prod_type_id=shop.id)
            db.session.add(web)
            db.session.flush()
            env = NativeEnvironment(name='DAST API', product_id=web.id)
            db.session.add(env)
            for user_id, role in (('e_owner', 'user'), ('e_maint', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.flush()
            db.session.add_all([
                NativeProductMember(product_type_id=shop.id, user_id='e_owner', access_level='owner'),
                NativeProjectMember(product_id=web.id, user_id='e_maint', access_level='maintainer'),
            ])
            cls.shop, cls.web, cls.env = shop.id, web.id, env.id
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
                              'DELETE FROM n_dast_route_source', 'DELETE FROM n_dast_scan_host',
                              "DELETE FROM audit_log WHERE action LIKE 'dast_%' OR action LIKE 'manual_scan%' "
                              "OR action LIKE 'scan_definition%'"):
                conn.execute(text(statement))
        from services import dast_api_spec
        from services import dast_scan_host_service as hosts
        from services import dast_scan_service as dast
        from services import manual_scan_service as ms
        from services import scan_definition_service as sds
        self.spec, self.hosts, self.dast, self.ms, self.sds = dast_api_spec, hosts, dast, ms, sds
        self.settings = _settings()
        hosts.add_host(db.session, self.user('e_owner'), product_type_id=self.shop, host='api.example.com',
                       active_allowed=True)
        hosts.add_host(db.session, self.user('e_owner'), product_type_id=self.shop, host='plain.example.com')
        self.reader = _Reader({'docs/openapi.json': _doc(), 'docs/writes.json': WRITES_DOC,
                               'docs/openapi.yaml': YAML_DOC, 'docs/only-writes.json': ONLY_WRITES_DOC,
                               'docs/evil.json': _doc(servers=[{'url': 'https://evil.example.com/'}]),
                               'docs/template.yaml': b'openapi: {{ version }}\n'})
        for target, value in (('services.dast_route_sources.resolve_project_repository',
                               lambda project: (dict(REPO), SimpleNamespace(provider='gitlab'))),
                              ('services.dast_route_sources.repository_reader', lambda connection: self.reader)):
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def user(self, user_id):
        from models import User
        return self.db.session.get(User, user_id)

    def define(self, name='pets-api', confirm=False, **options):
        options.setdefault('target_url', TARGET)
        return self.sds.create_definition(self.db.session, self.user('e_maint'), project_id=self.web, name=name,
                                          scanner='ZAP', environment_id=self.env, options=options,
                                          confirm_active=confirm)

    def enqueue(self, definition, override=None):
        from models.native import NativeEnvironment
        return self.dast.prepare_and_enqueue_dast(
            self.db.session, self.db.session.get(NativeEnvironment, self.env), definition, override_url=override,
            user=self.user('e_maint'), settings=self.settings, requested_by=self.user('e_maint'),
            audit_action='manual_scan_enqueued', audit_actor=self.user('e_maint'))

    def audits(self, prefix):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return (self.db.session.query(AuditLog).filter(AuditLog.action.like(f'{prefix}%'))
                .order_by(AuditLog.id).all())


class DocumentTest(_Base):

    def refused(self, data, sentence, target=TARGET):
        with self.assertRaises(self.spec.DastApiSpecError) as caught:
            self.spec.check_document(data, target)
        self.assertEqual(caught.exception.msgid, sentence)

    def test_an_openapi_3_document_on_the_target_is_read(self):
        facts = self.spec.check_document(_doc(), TARGET)
        self.assertEqual((facts.format, facts.version, facts.title, facts.paths, facts.operations, facts.write_methods),
                         ('json', '3.0.3', 'Pets', 2, 2, ()))
        facts = self.spec.check_document(YAML_DOC, TARGET)
        self.assertEqual((facts.format, facts.version), ('yaml', '3.0.3'))
        self.assertEqual(self.spec.check_document(WRITES_DOC, TARGET).write_methods, ('DELETE', 'POST', 'PUT'))
        facts = self.spec.check_document(WRITES_DOC, TARGET)
        self.assertEqual((facts.operations, facts.write_operations, facts.read_operations), (4, 3, 1))

    def test_every_absolute_server_must_be_the_target(self):
        for servers in ([{'url': 'https://evil.example.com/v1'}], [{'url': 'http://api.example.com/'}],
                        [{'url': 'https://api.example.com:8443/'}], [{'url': '//evil.example.com/'}],
                        [{'url': 'https://{tenant}.example.com/'}], 'https://api.example.com'):
            with self.subTest(servers=servers):
                self.refused(_doc(servers=servers), self.spec.SERVERS_REFUSED)
        self.refused(_doc(paths={'/a': {'servers': [{'url': 'https://evil.example.com'}], 'get': {}}}),
                     self.spec.SERVERS_REFUSED)
        self.refused(_doc(paths={'/a': {'get': {'servers': [{'url': 'https://evil.example.com'}]}}}),
                     self.spec.SERVERS_REFUSED)
        for servers in ([{'url': '/v1'}], [{'url': 'v1'}], [], [{'url': 'https://API.EXAMPLE.com:443/x'}],
                        [{'url': 'https://{env}.example.com', 'variables': {'env': {'default': 'api'}}}]):
            with self.subTest(servers=servers):
                self.spec.check_document(_doc(servers=servers), TARGET)

    def test_swagger_2_host_and_schemes(self):
        def swagger(**fields):
            return json.dumps(dict({'swagger': '2.0', 'paths': {'/a': {'get': {}}}}, **fields)).encode()
        self.assertEqual(self.spec.check_document(swagger(host='api.example.com', schemes=['https']), TARGET).version,
                         '2.0')
        self.spec.check_document(swagger(), TARGET)
        self.refused(swagger(host='evil.example.com'), self.spec.SERVERS_REFUSED)
        self.refused(swagger(host='api.example.com:8443'), self.spec.SERVERS_REFUSED)
        self.refused(swagger(schemes=['http']), self.spec.SERVERS_REFUSED)

    def test_shape_size_and_references(self):
        self.refused(json.dumps({'swagger': '1.2', 'paths': {}}).encode(), self.spec.NOT_OPENAPI)
        self.refused(json.dumps({'openapi': '3.0.0', 'swagger': '2.0', 'paths': {}}).encode(), self.spec.NOT_OPENAPI)
        self.refused(json.dumps({'openapi': '3.0.0'}).encode(), self.spec.NOT_OPENAPI)
        self.refused(_doc(paths={}), self.spec.NO_OPERATIONS)
        self.refused(_doc(paths={'/a': {'$ref': 'https://evil.example.com/a.yaml'}}), self.spec.EXTERNAL_REF)
        self.refused(_doc(components={'x': [{'$ref': 'other.json#/a'}]}), self.spec.EXTERNAL_REF)
        self.refused(YAML_DOC + b'---\nopenapi: 3.0.0\n', self.spec.ONE_DOCUMENT)
        big = b'{"openapi": "3.0.0", "x": "' + b'a' * self.spec.DOCUMENT_MAX_BYTES + b'", "paths": {}}'
        self.refused(big, self.spec.TOO_LARGE)
        with self.assertRaises(self.spec.DastApiSpecError):
            self.spec.check_document(b'openapi: 3.0.0\npaths: &p {}\nother: *p\n', TARGET)   # DAST-04: no alias
        with self.assertRaises(self.spec.DastApiSpecError):
            self.spec.check_document(b'', TARGET)

    def test_a_refused_document_is_not_retried_but_an_address_that_did_not_answer_is(self):
        runner_sentence = 'The API document address did not answer with the document.'
        self.assertTrue(runner_sentence.startswith(self.spec.NOT_FETCHED_TEXT))
        task = SimpleNamespace(scanner='ZAP', exit_code=79, error=str(self.spec.NOTHING_TO_SCAN),
                               error_i18n=[{'msgid': self.spec.NOTHING_TO_SCAN, 'params': {}}])
        job = SimpleNamespace(kind='dast', tasks=[task])
        errors = self.spec.no_retry_errors(job)
        self.assertEqual([item.msgid for item in errors], [self.spec.NOTHING_TO_SCAN, self.spec.NO_RETRY_SENTENCE])
        task.error, task.error_i18n = f'x; {runner_sentence}', None
        self.assertIsNone(self.spec.no_retry_errors(job))
        # DAST-20-E-F2: a 401, 403 or redirect on the address is a refusal, not "did not answer": no retry.
        task.error, task.error_i18n = str(self.spec.ADDRESS_REFUSED), [{'msgid': self.spec.ADDRESS_REFUSED,
                                                                         'params': {}}]
        self.assertFalse(self.spec.ADDRESS_REFUSED.startswith(self.spec.NOT_FETCHED_TEXT))
        self.assertEqual([item.msgid for item in self.spec.no_retry_errors(job)],
                         [self.spec.ADDRESS_REFUSED, self.spec.NO_RETRY_SENTENCE])
        task.error = 'ZAP was not started (exit code 79)'
        self.assertEqual(len(self.spec.no_retry_errors(job)), 2)          # no stored i18n: the code's own sentence
        task.exit_code = 78
        self.assertIsNone(self.spec.no_retry_errors(job))
        self.assertIsNone(self.spec.no_retry_errors(SimpleNamespace(kind='repository', tasks=[task])))

    def test_the_runner_refusal_cut_to_300_characters_is_stored_whole(self):
        # DAST-20-E-F1 (mscan run 2b): the runner's last output keeps 300 characters; NOTHING_TO_SCAN has 320.
        from services import scan_diagnostics_service as diagnostics
        cut = ' '.join(str(self.spec.NOTHING_TO_SCAN).split())[-diagnostics.SCANNER_OUTPUT_CHARS:]
        self.assertFalse(cut.startswith('Every'))
        job = SimpleNamespace(kind='dast', config_snapshot={})
        task = SimpleNamespace(scanner='ZAP', dast_auth=None, image='localhost:5000/zap', image_digest=None)
        errors = diagnostics.scanner_failure_errors(job, task, 79, output=cut)
        self.assertEqual(errors[-1].msgid, self.spec.NOTHING_TO_SCAN)
        other = diagnostics.scanner_failure_errors(job, task, 79, output='The API document file is missing from the '
                                                                        'scan container.')
        self.assertEqual(other[-1].msgid, "The scanner's last output: %(output)s")

    def test_the_methods_rule(self):
        # A document with writes is no longer refused: the runner removes them (tests/test_dast_20e_runner.py).
        self.assertFalse(hasattr(self.spec, 'assert_writes_allowed'))
        self.assertEqual(self.spec.check_document(ONLY_WRITES_DOC, TARGET).read_operations, 0)
        self.assertTrue(self.spec.writes_requested({'mode': 'active'}))
        self.assertTrue(self.spec.writes_requested({'api_source': 'url', 'api_writes': True}))
        self.assertFalse(self.spec.writes_requested({'api_writes': True}))       # only an API scan has it
        self.assertEqual(self.spec.host_mode({'zap_api_source': 'repository', 'zap_api_writes': True}), 'active')


class DefinitionTest(_Base):

    def test_without_a_source_every_api_option_is_dropped(self):
        definition = self.define(api_source='none', api_spec_url='https://api.example.com/openapi.json',
                                 api_writes=True)
        self.assertFalse(any(key.startswith('api_') for key in definition.options))
        definition = self.define(name='plain')
        self.assertNotIn('api_source', definition.options)

    def test_an_address_must_be_on_the_targets_origin(self):
        definition = self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json',
                                 api_spec_path='docs/openapi.json')
        self.assertEqual(definition.options['api_spec_url'], 'https://api.example.com/openapi.json')
        self.assertNotIn('api_spec_path', definition.options)
        for url in ('https://other.example.com/openapi.json', 'http://api.example.com/openapi.json',
                    'https://api.example.com:8443/openapi.json'):
            with self.subTest(url=url), self.assertRaises(self.sds.ScanDefinitionError):
                self.define(name='bad', api_source='url', api_spec_url=url)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.define(name='no-url', api_source='url')

    def test_a_repository_source_needs_a_path_a_ref_and_a_readable_repository(self):
        definition = self.define(api_source='repository', api_spec_path='docs/openapi.yaml', api_spec_ref='main')
        self.assertEqual((definition.options['api_spec_path'], definition.options['api_spec_ref']),
                         ('docs/openapi.yaml', 'main'))
        for options in ({'api_spec_path': '../secret.yaml', 'api_spec_ref': 'main'},
                        {'api_spec_path': '/etc/openapi.yaml', 'api_spec_ref': 'main'},
                        {'api_spec_path': 'docs/openapi.txt', 'api_spec_ref': 'main'},
                        {'api_spec_path': 'docs/openapi.yaml'},
                        {'api_spec_path': 'docs/openapi.yaml', 'api_spec_ref': 'bad..ref'}):
            with self.subTest(options=options), self.assertRaises(self.sds.ScanDefinitionError):
                self.define(name='bad-repo', api_source='repository', **options)
        from services import dast_route_sources as sources
        refusal = sources.DastRouteSourceError(
            'api-web has no repository address on any of its Environments; set one in the Environment settings, or '
            'load the document as a file.')
        with patch('services.dast_route_sources.resolve_project_repository', side_effect=refusal), \
                self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.define(name='no-repo', api_source='repository', api_spec_path='docs/openapi.yaml', api_spec_ref='main')
        self.assertIn('no repository address', str(caught.exception))
        self.assertEqual(self.reader.calls, [])          # saving reads nothing from the SCM host

    def test_operations_that_change_data_need_the_confirmation_and_the_hosts_permission(self):
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json', api_writes=True)
        self.assertIn('same confirmation as active mode', str(caught.exception))
        definition = self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json',
                                 api_writes=True, confirm=True)
        self.assertEqual(definition.options['active_confirmed_host'], 'api.example.com')
        self.assertEqual(definition.options['mode'], 'passive')
        with self.assertRaises(self.sds.ScanDefinitionError):
            # The host row does not allow active scans, so it does not allow operations that change data either.
            self.define(name='plain-writes', target_url='https://plain.example.com/', api_source='url',
                        api_spec_url='https://plain.example.com/openapi.json', api_writes=True, confirm=True)
        # A passive API definition without writes needs neither.
        self.define(name='plain-read', target_url='https://plain.example.com/', api_source='url',
                    api_spec_url='https://plain.example.com/openapi.json')


class RunTest(_Base):

    def repo_definition(self, path='docs/openapi.json', **options):
        return self.define(api_source='repository', api_spec_path=path, api_spec_ref='main', **options)

    def test_a_repository_document_is_read_at_one_commit_checked_and_frozen(self):
        job = self.enqueue(self.repo_definition())
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.dast_api_document, _doc().decode())
        snapshot = job.config_snapshot
        self.assertEqual((snapshot['zap_api_source'], snapshot['zap_api_spec_path'], snapshot['zap_api_spec_ref'],
                          snapshot['zap_api_spec_sha'], snapshot['zap_api_spec_format'],
                          snapshot['zap_api_spec_repository'], snapshot['dast_api_writes_allowed']),
                         ('repository', 'docs/openapi.json', 'main', SHA, 'json', 'gitlab.example.com/shop/api', False))
        self.assertNotIn('Pets', json.dumps(snapshot))                # the document is not in the snapshot
        self.assertEqual(self.reader.calls, [('ref', 'shop/api', 'main'), ('file', 'shop/api', 'docs/openapi.json',
                                                                          SHA)])
        self.assertEqual(job.tasks[0].expected_report_kinds[-1], 'zap_api_spec')
        detail = self.audits('manual_scan_enqueued')[-1].detail
        self.assertIn('API scan from gitlab.example.com/shop/api:docs/openapi.json@main (aaaaaaaaaaaa)', detail)

    def test_a_document_the_scan_cannot_take_is_refused_at_enqueue(self):
        for path, words in (('docs/evil.json', "servers are not the target"),
                            ('docs/missing.json', 'was not found'),
                            ('docs/template.yaml', 'is a template')):
            with self.subTest(path=path):
                definition = self.repo_definition(path=path, name=path.split('/')[1].split('.')[0])
                with self.assertRaises(self.sds.ScanDefinitionError) as caught:
                    self.enqueue(definition)
                self.assertIn(words, str(caught.exception))
        from models.manual_scan import ManualScanJob
        self.assertEqual(self.db.session.query(ManualScanJob).count(), 0)

    def test_a_passive_scan_of_a_document_with_writes_is_queued_without_the_permission(self):
        # DAST-20-E follow-up: the runner removes the writes, so neither api_writes nor the confirmation is needed.
        job = self.enqueue(self.repo_definition(path='docs/writes.json', name='writes-passive'))
        job = self.db.session.get(type(job), job.id)
        snapshot = job.config_snapshot
        self.assertEqual((snapshot['dast_api_writes_allowed'], snapshot['dast_active_allowed'],
                          snapshot['zap_api_spec_operations'], snapshot['zap_api_spec_read_operations']),
                         (False, False, 4, 1))
        self.assertEqual(job.dast_api_document, WRITES_DOC.decode())      # the pod gets the whole document
        line = self.spec.describe(snapshot)
        self.assertFalse(line['writes'])

    def test_a_repository_document_of_writes_only_is_refused_at_enqueue_when_writes_are_not_allowed(self):
        # The save passes (nothing is read then); the enqueue counts the operations and refuses with the fixed sentence.
        definition = self.repo_definition(path='docs/only-writes.json', name='only-writes')
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.enqueue(definition)
        self.assertEqual(str(caught.exception), str(self.spec.NOTHING_TO_SCAN))
        from models.manual_scan import ManualScanJob
        self.assertEqual(self.db.session.query(ManualScanJob).count(), 0)

    def test_with_the_permission_a_document_of_writes_only_is_queued_whole(self):
        job = self.enqueue(self.repo_definition(path='docs/only-writes.json', name='only-writes-ok', api_writes=True,
                                                confirm=True))
        job = self.db.session.get(type(job), job.id)
        self.assertTrue(job.config_snapshot['dast_api_writes_allowed'])
        self.assertEqual(job.config_snapshot['zap_api_spec_read_operations'], 0)
        self.assertEqual(job.dast_api_document, ONLY_WRITES_DOC.decode())

    def test_operations_that_change_data_run_when_the_definition_allows_them(self):
        job = self.enqueue(self.repo_definition(path='docs/writes.json', api_writes=True, confirm=True))
        job = self.db.session.get(type(job), job.id)
        self.assertTrue(job.config_snapshot['dast_api_writes_allowed'])
        self.assertTrue(job.config_snapshot['dast_active_allowed'])
        self.assertIn('operations that change data allowed', self.audits('manual_scan_enqueued')[-1].detail)

    def test_an_address_is_frozen_and_read_by_the_runner(self):
        definition = self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json')
        job = self.enqueue(definition)
        job = self.db.session.get(type(job), job.id)
        self.assertIsNone(job.dast_api_document)
        self.assertEqual(job.config_snapshot['zap_api_spec_url'], 'https://api.example.com/openapi.json')
        self.assertEqual(self.reader.calls, [])
        # The API answer drops the address with its path, like the target's.
        view = self.dast.api_view({'config_snapshot': dict(job.config_snapshot)}, job)
        self.assertNotIn('zap_api_spec_url', view['config_snapshot'])
        self.assertNotIn('api_spec_url', view['config_snapshot']['definition_options'])

    def test_an_override_to_another_host_is_refused(self):
        definition = self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json')
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.enqueue(definition, override='https://plain.example.com/')
        self.assertIn('for its saved host only', str(caught.exception))

    def test_dispatch_writes_the_configmap_and_the_cleanup_deletes_it(self):
        from services import k8s_scan_job_service as k8s
        from services import scan_runner_service as runner
        job = self.enqueue(self.repo_definition(path='docs/openapi.yaml'))
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertTrue(result['dispatched'], result)
        name = k8s.dast_spec_config_map_name(job.id, 1)
        self.assertEqual(client.config_maps, {name: {'openapi.yaml': YAML_DOC.decode()}})
        manifest = client.jobs[0]
        spec = manifest['spec']['template']['spec']
        mounted = {c['name'] for c in spec['initContainers'] + spec['containers']
                   if any(m['name'] == k8s.DAST_SPEC_VOLUME for m in c.get('volumeMounts') or [])}
        self.assertEqual(mounted, {'scanner-zap'})
        self.assertEqual(k8s.admission_violations(manifest, zap_image_ref=ZAP_IMAGE, dast_spec_config_map=name), [])
        self.assertNotIn('Pets', json.dumps(manifest))
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.config_snapshot['dast_spec_config_map'], name)
        job.status = self.ms.SUCCEEDED
        self.db.session.commit()
        self.assertTrue(runner.delete_dast_spec_config_maps(self.db.session, job, client=client,
                                                            settings=self.settings))
        self.assertIn(name, client.deleted)
        client.deleted.clear()
        runner.cleanup_job_resources(self.db.session, job, client=client, settings=self.settings)
        self.assertIn(name, client.deleted)

    def test_a_job_without_its_document_fails_at_dispatch(self):
        from services import scan_runner_service as runner
        job = self.enqueue(self.repo_definition())
        job = self.db.session.get(type(job), job.id)
        job.dast_api_document = None
        self.db.session.commit()
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertFalse(result['dispatched'])
        self.assertEqual((client.jobs, client.config_maps), ([], {}))
        self.db.session.expire_all()
        self.assertIn('no usable OpenAPI document', self.db.session.get(type(job), job.id).error or '')

    def test_a_web_job_dispatches_as_before(self):
        from services import scan_runner_service as runner
        job = self.enqueue(self.define(name='web-only'))
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(client.config_maps, {})
        self.assertNotIn('zap-api-scan.py', json.dumps(client.jobs[0]))
        job = self.db.session.get(type(job), job.id)
        self.assertNotIn('dast_spec_config_map', job.config_snapshot)
        self.assertEqual(job.tasks[0].expected_report_kinds, ['zap_report', 'zap_html', 'zap_visited_urls'])

    def started_job(self, definition):
        job = self.enqueue(definition)
        job = self.db.session.get(type(job), job.id)
        job.attempt, job.status = 1, self.ms.RUNNING
        for task in job.tasks:
            task.attempt, task.status = 1, 'running'
        self.db.session.commit()
        _, raw = self.ms.issue_callback_credential(self.db.session, job, settings=self.settings, commit=True)
        return job, raw

    def test_a_completed_scan_stores_its_document_as_a_routing_source(self):
        from models.native import NativeDastRouteSource
        from services import manual_scan_callback_service as callback
        from tests.test_dast_20b_run_and_import import _zap
        job, raw = self.started_job(self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json'))
        task = job.tasks[0]
        for kind, payload in (('zap_api_spec', _doc()), ('zap_visited_urls', b'https://api.example.com/v1/pets\n')):
            callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                                   report_kind=kind, filename='f', payload=payload, settings=self.settings)
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=_zap('https://api.example.com/v1/pets'),
                               exit_code=2, settings=self.settings)
        self.db.session.expire_all()
        rows = self.db.session.query(NativeDastRouteSource).all()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.origin, row.kind, row.product_id, row.project_id), ('scan', 'openapi', self.shop,
                                                                                  self.web))
        self.assertTrue(row.label.startswith('scan:pets-api https://api.example.com/openapi.json'))
        self.assertIn('/v1', json.dumps(row.entries))
        self.assertEqual(len(self.audits('dast_route_source_load')), 1)
        # The same document again: already loaded, no row, no audit.
        result = self.spec.store_scanned_document(self.db.session, self.db.session.get(type(job), job.id),
                                                  self.db.session.get(type(task), task.id), 1, 0)
        self.assertTrue(result.already_loaded)
        self.assertEqual(self.db.session.query(NativeDastRouteSource).count(), 1)
        # A failed run stores nothing.
        self.assertIsNone(self.spec.store_scanned_document(self.db.session, self.db.session.get(type(job), job.id),
                                                           self.db.session.get(type(task), task.id), 1, 3))
        from services import dast_route_sources as sources
        self.assertEqual(sources.origin_label('scan'), 'DAST API scan')

    def test_a_refused_document_stops_the_rail_at_the_document_step(self):
        from services import manual_scan_callback_service as callback
        from services import scan_live_service as live
        job, raw = self.started_job(self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json'))
        task = job.tasks[0]
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=79,
                               scanner_error=self.spec.SERVERS_REFUSED, settings=self.settings)
        self.db.session.refresh(task)
        self.assertEqual((task.status, task.exit_code), ('failed', 79))
        self.assertIn('the API document could not be used', task.error)
        self.assertNotIn('did not answer from the scan runner', task.error)
        rows = live._zap_substages(self.db.session, job, {'state': 'failed', 'exit_code': 79}, True)
        self.assertEqual([(r['key'], r['state']) for r in rows],
                         [('reachability', 'succeeded'), ('document', 'failed'), ('scan', 'skipped'),
                          ('report', 'skipped')])
        self.assertEqual(rows[2]['label'], 'API requests and passive scan')

    def refuse_document(self, sentence, *, attempt=1):
        from services import manual_scan_callback_service as callback
        job, raw = self.started_job(self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json'))
        task = job.tasks[0]
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=79,
                               scanner_error=sentence, settings=self.settings)
        self.db.session.expire_all()
        return self.db.session.get(type(job), job.id)

    def test_an_address_that_refused_the_request_is_dead_lettered_at_once_with_its_sentence(self):
        # DAST-20-E-F2: a 401, 403 or redirect fails the same way again, so no retry (a second login grant costs).
        job = self.refuse_document(self.spec.ADDRESS_REFUSED)
        self.assertEqual(job.status, self.ms.DEAD_LETTER)
        self.assertIn(str(self.spec.ADDRESS_REFUSED), job.error)
        self.assertIn(str(self.spec.NO_RETRY_SENTENCE), job.error)
        self.assertIn(str(self.spec.ADDRESS_REFUSED), job.tasks[0].error)

    def test_an_address_that_did_not_answer_keeps_its_retry_and_the_dead_letter_after_the_budget_has_the_reasons(self):
        from services import scan_runner_service as runner
        job = self.refuse_document('The API document address did not answer with the document.')
        self.assertEqual(job.status, self.ms.FAILED)           # a passing fault: the budgeted retry stays
        self.assertFalse(job.error)                            # the callback named no reason for the job itself
        job.attempt = job.max_attempts                         # the budget is spent
        self.db.session.commit()
        runner.dispatch_pending_jobs(self.db.session, settings=self.settings, k8s_client=_FakeK8s(),
                                     base_url='https://dash.example')
        self.db.session.expire_all()
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.status, self.ms.DEAD_LETTER)
        self.assertEqual(job.error, job.tasks[0].error)        # the same reasons the stage shows
        self.assertIn('did not answer with the document', job.error)

    def test_a_dead_letter_keeps_an_error_the_job_already_has(self):
        job = self.refuse_document('The API document address did not answer with the document.')
        job.error = 'Kept.'
        self.db.session.commit()
        self.ms.dead_letter_exhausted(self.db.session, job)
        self.assertEqual((job.status, job.error), (self.ms.DEAD_LETTER, 'Kept.'))


class PagesTest(_Base):

    def login_as(self, user_id):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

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

    def test_a_failed_empty_zap_report_does_not_claim_api_reads_or_writes(self):
        from services import manual_scan_callback_service as callback
        from models.manual_scan import ManualScanReport
        self.store_run_settings()
        definition = self.define(api_source='url', api_spec_url='https://api.example.com/openapi.json')
        job = self.enqueue(definition)
        job = self.db.session.get(type(job), job.id)
        job.attempt, job.status = 1, self.ms.RUNNING
        task = job.tasks[0]
        task.attempt, task.status = 1, 'running'
        self.db.session.commit()
        _, raw = self.ms.issue_callback_credential(self.db.session, job, settings=self.settings, commit=True)
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=79,
                               scanner_error=self.spec.SERVERS_REFUSED, settings=self.settings)
        self.db.session.expire_all()
        report = self.db.session.query(ManualScanReport).filter_by(job_id=job.id, report_kind='zap_report').one()
        self.assertEqual((report.status, report.size_bytes, report.artifact_data), ('failed', 0, ''))
        client = self.login_as('e_maint')
        for writes_allowed in (False, True):
            with self.subTest(writes_allowed=writes_allowed):
                stored = self.db.session.get(type(job), job.id)
                stored.config_snapshot = dict(stored.config_snapshot or {}, dast_api_writes_allowed=writes_allowed)
                self.db.session.commit()
                response = client.get(f'/scans/{job.id}')
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertNotIn('data-dast-api-reads', html)
                self.assertNotIn('data-dast-api-writes', html)

    def test_the_form_the_run_page_and_the_scan_page_show_the_mode_and_the_document(self):
        self.store_run_settings()
        definition = self.define(api_source='repository', api_spec_path='docs/openapi.json', api_spec_ref='main')
        client = self.login_as('e_maint')
        form = client.get(f'/project/{self.web}/scan-definitions/new', query_string={'scanner': 'ZAP'})
        html = form.get_data(as_text=True)
        self.assertEqual(form.status_code, 200, html[:300])
        self.assertIn('data-definition-api-source', html)
        self.assertIn('name="opt_api_spec_path"', html)
        self.assertIn('name="opt_api_writes"', html)
        run = client.get('/scans/dast/run', query_string={'definition_id': definition.id})
        html = run.get_data(as_text=True)
        self.assertEqual(run.status_code, 200)
        self.assertIn('data-dast-run-api="repository"', html)
        self.assertIn('docs/openapi.json @ main', html)
        job = self.enqueue(definition)
        page = client.get(f'/scans/{job.id}')
        html = page.get_data(as_text=True)
        self.assertEqual(page.status_code, 200)
        self.assertIn('data-dast-api="repository"', html)
        self.assertIn('gitlab.example.com/shop/api:docs/openapi.json @ main', html)
        self.assertIn('aaaaaaaaaaaa', html)
        self.assertNotIn('data-dast-api-reads', html)        # nothing ran yet: no line about what was sent
        for exit_code, shown in ((79, False), (0, True), (1, True), (2, True)):
            with self.subTest(exit_code=exit_code):
                task = self.db.session.get(type(job), job.id).tasks[0]
                task.exit_code = exit_code
                self.db.session.commit()
                html = client.get(f'/scans/{job.id}').get_data(as_text=True)
                # DAST-20-E-F2: a passive scan that ran sent the read operations only; a refused document sent nothing
                self.assertEqual('data-dast-api-reads' in html, shown)
        # The writes line says what ZAP sent too, so a refused document (exit 79) shows neither line.
        stored = self.db.session.get(type(job), job.id)
        stored.config_snapshot = dict(stored.config_snapshot or {}, dast_api_writes_allowed=True)
        self.db.session.commit()
        for exit_code, shown in ((79, False), (0, True), (1, True), (2, True)):
            with self.subTest(writes_exit_code=exit_code):
                task = self.db.session.get(type(job), job.id).tasks[0]
                task.exit_code = exit_code
                self.db.session.commit()
                html = client.get(f'/scans/{job.id}').get_data(as_text=True)
                self.assertEqual('data-dast-api-writes' in html, shown)
                self.assertNotIn('data-dast-api-reads', html)

