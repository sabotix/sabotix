"""DAST-20-B: running a saved DAST scan definition, from Run scan to the import, against PostgreSQL.

Plan: internal plan DAST-20 (sections 1.3, 1.4, 1.2's dispatch re-check, 5 and 6; part B of section 9);
owner decisions Q2 (maintainers, owners and staff start a DAST scan, developers do not) and Q3 (a run closes findings only
when it scanned exactly the saved target, completed and wrote its visited list).

- the three override cases: the same address after normalisation (the saved stream, closes), another path of the host
  (the saved stream, closes nothing), another host (an ad-hoc stream, closes nothing); an unlisted host is refused;
  "Update the definition" saves the new target first and runs it as the saved one; an active definition cannot be
  pointed at another host;
- the job: kind 'dast', the effective target and host, no ref or commit, the frozen stream; the enqueue audit row names
  the host and the override; one in-flight DAST job per host across environments;
- the gate: no ZAP image or ZAP not enabled keeps a definition saved, not run; a repository scan and a bare enqueue
  never start one (the API trigger and schedules do since DAST-20-C);
- dispatch asks the host list again (a row disabled since the queue ends the job and frees the slot) and submits a Job
  with no clone Secret;
- the import: the definition's stream and service, no branch, tagged `dast`; the stored visited list reaches the
  import and its routing; `close_old_findings` only for the saved target with a completed run and a visited list;
- the pages: the Run scan section, the DAST run page and its preview sentences, the developer's 403, the scan page's
  target block; the readiness rows `zap_image` and `dast_hosts`.
Not run on a laptop: the VM runs it.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from xml.sax.saxutils import escape

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from tests import pg_support

TARGET = 'https://app.example.com/'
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


def _zap(*uris):
    """A ZAP report with one High alert per URI."""
    items = ''.join(f"""
      <alertitem><alert>Issue at {escape(uri)}</alert><riskdesc>High (Medium)</riskdesc><desc>Observed.</desc>
        <cweid>79</cweid><instances><instance><uri>{escape(uri)}</uri><method>GET</method><param>q</param></instance>
        </instances></alertitem>""" for uri in uris)
    return (f'<?xml version="1.0"?><OWASPZAPReport><site name="https://app.example.com" host="app.example.com" '
            f'port="443" ssl="true"><alerts>{items}</alerts></site></OWASPZAPReport>').encode()


class _FakeK8s:
    """What dispatch asks of the cluster: reachable, no earlier Job, and it records the Secrets and the Job."""

    def __init__(self):
        self.secrets, self.jobs = [], []

    def available(self):
        return True

    def list_jobs(self, namespace=None, label_selector=None):
        return []

    def get_job(self, name, namespace=None):
        return None

    def apply_secret(self, name, data, namespace=None, labels=None, secret_type=None):
        self.secrets.append(name)

    def create_job(self, manifest):
        self.jobs.append(manifest)
        return manifest, False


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
            from models.native import NativeEnvironment, NativeProduct, NativeProductMember, NativeProject, NativeProjectMember
            shop, routed = NativeProduct(name='dast-b-shop'), NativeProduct(name='dast-b-routed')
            db.session.add_all([shop, routed])
            db.session.flush()
            web = NativeProject(name='dast-b-web', prod_type_id=shop.id)
            front = NativeProject(name='dast-b-front', prod_type_id=routed.id)
            orders = NativeProject(name='dast-b-orders', prod_type_id=routed.id)
            db.session.add_all([web, front, orders])
            db.session.flush()
            env = NativeEnvironment(name='DAST Baseline', product_id=web.id)          # no repository
            staging = NativeEnvironment(name='DAST Staging', product_id=web.id)
            front_env = NativeEnvironment(name='DAST Baseline', product_id=front.id)
            db.session.add_all([env, staging, front_env])
            for user_id, role in (('b_admin', 'admin'), ('b_owner', 'user'), ('b_maint', 'user'), ('b_dev', 'user'),
                                  ('b_reader', 'read_only')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.flush()
            db.session.add_all([
                NativeProductMember(product_type_id=shop.id, user_id='b_owner', access_level='owner'),
                NativeProductMember(product_type_id=routed.id, user_id='b_owner', access_level='owner'),
                NativeProjectMember(product_id=web.id, user_id='b_maint', access_level='maintainer'),
                NativeProjectMember(product_id=front.id, user_id='b_maint', access_level='maintainer'),
                NativeProjectMember(product_id=web.id, user_id='b_dev', access_level='developer'),
            ])
            cls.shop, cls.routed = shop.id, routed.id
            cls.web, cls.front, cls.orders = web.id, front.id, orders.id
            cls.env, cls.staging, cls.front_env = env.id, staging.id, front_env.id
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
                              'DELETE FROM n_dast_scan_host'):
                conn.execute(text(statement))
        from services import dast_scan_host_service as hosts
        from services import dast_scan_service as dast
        from services import manual_scan_service as ms
        from services import scan_definition_service as sds
        self.hosts, self.dast, self.ms, self.sds = hosts, dast, ms, sds
        self.settings = _settings()
        for host, product in (('app.example.com', self.shop), ('other.example.com', self.shop),
                              ('app.example.com', self.routed)):
            hosts.add_host(db.session, self.user('b_owner'), product_type_id=product, host=host)
        hosts.add_host(db.session, self.user('b_owner'), product_type_id=self.shop, host='active.example.com',
                       active_allowed=True)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def user(self, user_id):
        from models import User
        return self.db.session.get(User, user_id)

    def env_row(self, env_id=None):
        from models.native import NativeEnvironment
        return self.db.session.get(NativeEnvironment, env_id or self.env)

    def define(self, name='web-baseline', env_id=None, project_id=None, **options):
        options.setdefault('target_url', TARGET)
        confirm = options.get('mode') == 'active'
        return self.sds.create_definition(self.db.session, self.user('b_maint'), project_id=project_id or self.web,
                                          name=name, scanner='ZAP', environment_id=env_id or self.env,
                                          options=options, confirm_active=confirm)

    def enqueue(self, definition, *, override=None, update=False, user='b_maint', env_id=None, settings=None):
        return self.dast.prepare_and_enqueue_dast(
            self.db.session, self.env_row(env_id or definition.environment_id), definition, override_url=override,
            update_definition=update, user=self.user(user), settings=settings or self.settings,
            requested_by=self.user(user), audit_action='manual_scan_enqueued', audit_actor=self.user(user))

    def finish(self, job):
        """End a job and free its slot, so the next run of the environment and host may queue."""
        job = self.db.session.get(type(job), job.id)
        job.status = self.ms.SUCCEEDED
        self.ms.release_active_slot(self.db.session, job.environment_id, job_id=job.id)
        self.db.session.commit()

    def count(self, table):
        return self.db.session.execute(text(f'SELECT count(*) FROM {table}')).scalar()


class RunTest(_Base):

    def test_classify_normalises_before_it_compares(self):
        cases = {'HTTPS://App.Example.com:443': 'saved', 'https://app.example.com': 'saved',
                 'https://app.example.com/admin': 'path', 'http://app.example.com/': 'path',
                 'https://app.example.com:8443/': 'path', 'https://other.example.com/': 'host'}
        for url, case in cases.items():
            with self.subTest(url=url):
                self.assertEqual(self.dast.classify(TARGET, url)[0], case)

    def test_the_saved_target_freezes_the_stream_and_the_target(self):
        from models.dashboard import AuditLog
        job = self.enqueue(self.define())
        self.assertEqual((job.kind, job.target_url, job.target_host), ('dast', TARGET, 'app.example.com'))
        self.assertIsNone(job.ref)
        self.assertIsNone(job.commit_sha)
        snapshot = job.config_snapshot
        self.assertEqual((snapshot['dast_case'], snapshot['dast_stream_title'], snapshot['service']),
                         ('saved', 'DAST web-baseline', 'web'))
        self.assertEqual(snapshot['zap_target_url'], TARGET)
        self.assertFalse(snapshot['close_old_findings'])
        self.assertEqual([t.scanner for t in job.tasks], ['ZAP'])
        self.assertEqual(job.tasks[0].expected_report_kinds, ['zap_report', 'zap_html', 'zap_visited_urls'])
        audit = (self.db.session.query(AuditLog).filter(AuditLog.action == 'manual_scan_enqueued')
                 .order_by(AuditLog.id.desc()).first())
        self.assertIn('target host app.example.com (passive)', audit.detail)
        self.assertNotIn('overridden', audit.detail)

    def test_another_path_keeps_the_stream_and_another_host_opens_an_adhoc_one(self):
        definition = self.define()
        path = self.enqueue(definition, override='https://app.example.com/admin')
        self.assertEqual((path.config_snapshot['dast_case'], path.config_snapshot['dast_stream_title'],
                          path.config_snapshot['service']), ('path', 'DAST web-baseline', 'web'))
        self.assertEqual(path.target_url, 'https://app.example.com/admin')
        self.finish(path)
        adhoc = self.enqueue(definition, override='https://other.example.com/')
        self.assertEqual((adhoc.config_snapshot['dast_case'], adhoc.config_snapshot['dast_stream_title'],
                          adhoc.config_snapshot['service']), ('host', 'DAST web-baseline (ad hoc)', 'web-adhoc'))
        self.assertEqual(self.db.session.get(type(definition), definition.id).options['target_url'], TARGET)
        from models.dashboard import AuditLog
        audit = (self.db.session.query(AuditLog).filter(AuditLog.action == 'manual_scan_enqueued')
                 .order_by(AuditLog.id.desc()).first())
        self.assertIn('target overridden (other.example.com)', audit.detail)

    def test_an_unlisted_or_unusable_override_is_refused(self):
        definition = self.define()
        for url in ('https://unlisted.example.com/', 'https://10.0.0.5/', 'https://user:pw@app.example.com/'):
            with self.subTest(url=url), self.assertRaises(self.ms.ManualScanError):
                self.enqueue(definition, override=url)
            self.db.session.rollback()
        self.assertEqual(self.count('manual_scan_job'), 0)

    def test_update_the_definition_saves_first_then_runs_the_saved_target(self):
        definition = self.define()
        job = self.enqueue(definition, override='https://other.example.com/', update=True)
        stored = self.db.session.get(type(definition), definition.id)
        self.assertEqual((stored.version, stored.options['target_url']), (2, 'https://other.example.com/'))
        self.assertEqual(stored.options['stream_title'], 'DAST web-baseline')
        self.assertEqual((job.config_snapshot['dast_case'], job.definition_version), ('saved', 2))
        self.assertIn('definition target updated', self.db.session.execute(text(
            "SELECT detail FROM audit_log WHERE action = 'manual_scan_enqueued' ORDER BY id DESC LIMIT 1")).scalar())
        self.assertEqual(self.db.session.execute(text(
            "SELECT count(*) FROM audit_log WHERE action = 'scan_definition_updated'")).scalar(), 1)
        with self.assertRaises(self.sds.ScanDefinitionError):     # a developer never updates it
            self.dast.prepare_and_enqueue_dast(
                self.db.session, self.env_row(), stored, override_url='https://app.example.com/',
                update_definition=True, user=self.user('b_dev'), settings=self.settings)

    def test_an_active_definition_is_never_pointed_at_another_host(self):
        definition = self.define(name='active-scan', target_url='https://active.example.com/', mode='active')
        with self.assertRaises(self.sds.ScanDefinitionError) as caught:
            self.enqueue(definition, override='https://other.example.com/')
        self.assertIn('active scan', str(caught.exception))
        self.db.session.rollback()
        job = self.enqueue(definition)
        self.assertTrue(job.config_snapshot['dast_active_allowed'])
        self.assertEqual(job.config_snapshot['zap_mode'], 'active')

    def test_one_in_flight_dast_job_per_host(self):
        first = self.enqueue(self.define())
        second = self.define(name='staging-baseline', env_id=self.staging)
        with self.assertRaises(self.ms.ManualScanConflict) as caught:
            self.enqueue(second)
        self.assertIn('app.example.com', str(caught.exception))
        self.db.session.rollback()
        self.finish(first)
        self.assertEqual(self.enqueue(second).target_host, 'app.example.com')

    def test_without_the_zap_image_or_zap_enabled_a_definition_is_saved_not_run(self):
        definition = self.define()
        for settings in (_settings(MANUAL_SCAN_IMAGE__ZAP=None), _settings(MANUAL_SCAN_SCANNERS='Trivy'),
                         _settings(MANUAL_SCAN_IMAGE__ZAP='ghcr.io/zaproxy/zaproxy:2.16.1')):
            with self.subTest(settings=settings), self.assertRaises(self.ms.ManualScanError):
                self.enqueue(definition, settings=settings)
            self.db.session.rollback()
            self.assertFalse(self.dast.runs_now(settings))
        self.assertTrue(self.dast.runs_now(self.settings))
        self.assertEqual(self.count('manual_scan_job'), 0)

    def test_a_repository_scan_and_a_bare_enqueue_never_start_one(self):
        """A ZAP definition goes through `dast_scan_service` only: the repository path and a bare enqueue refuse it. The
        API trigger and a schedule start one since DAST-20-C (tests/test_dast_20c_api_trigger.py, test_dast_20c_schedules.py)."""
        from services import manual_scan_scm_service as scm
        definition = self.define()
        with self.assertRaises(self.ms.ManualScanConflict):
            scm.prepare_and_enqueue(self.db.session, self.env_row(), ref='main', definition=definition,
                                    settings=self.settings)
        self.db.session.rollback()
        with self.assertRaises(self.ms.ManualScanConflict):
            self.ms.enqueue_manual_scan(self.db.session, environment=self.env_row(), scm={}, ref='main',
                                        commit_sha='a' * 40, scanners=['ZAP'], settings=self.settings)
        self.db.session.rollback()
        self.assertEqual(self.count('manual_scan_job'), 0)

    def test_who_may_start_a_dast_scan(self):
        self.assertTrue(self.dast.can_start(self.user('b_maint'), self.web))
        self.assertTrue(self.dast.can_start(self.user('b_admin'), self.web))
        self.assertFalse(self.dast.can_start(self.user('b_dev'), self.web))
        self.assertFalse(self.dast.can_start(self.user('b_reader'), self.web))


class DispatchTest(_Base):

    def test_dispatch_asks_the_host_list_again(self):
        from services import scan_runner_service as runner
        job = self.enqueue(self.define())
        row = next(r for r in self.hosts.list_product_rows(self.db.session, self.shop) if r.host == 'app.example.com')
        self.hosts.set_disabled(self.db.session, self.user('b_owner'), row.id, True)
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertFalse(result['dispatched'])
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.status, self.ms.DEAD_LETTER)
        self.assertIn('app.example.com', job.error)
        self.assertIn('no longer allows', job.error)
        self.assertEqual(client.jobs, [])
        self.assertEqual(self.count('manual_scan_active_slot'), 0)

    def test_dispatch_submits_a_dast_job_without_a_clone_secret(self):
        from services import k8s_scan_job_service as k8s
        from services import scan_runner_service as runner
        job = self.enqueue(self.define())
        client = _FakeK8s()
        result = runner.dispatch_job(self.db.session, job, settings=self.settings, k8s_client=client,
                                     base_url='https://dash.example')
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(client.secrets, [k8s.callback_secret_name(job.id, 1)])
        manifest = client.jobs[0]
        spec = manifest['spec']['template']['spec']
        self.assertEqual([c['name'] for c in spec['initContainers']], ['runner-tools', 'scanner-zap'])
        self.assertEqual(spec['initContainers'][1]['image'], ZAP_IMAGE)
        self.assertEqual(k8s.admission_violations(manifest, zap_image_ref=ZAP_IMAGE), [])
        job = self.db.session.get(type(job), job.id)
        self.assertEqual(job.tasks[0].image_digest, 'sha256:' + 'e' * 64)


class ImportTest(_Base):

    def start(self, job):
        """What dispatch leaves behind: attempt 1, running, and the callback credential (its raw token returned)."""
        job = self.db.session.get(type(job), job.id)
        job.attempt = 1
        job.status = self.ms.RUNNING
        for task in job.tasks:
            task.attempt = 1
            task.status = 'running'
        self.db.session.commit()
        _, raw = self.ms.issue_callback_credential(self.db.session, job, settings=self.settings, commit=True)
        return job, raw

    def deliver(self, job, raw, *, report, visited, exit_code=2):
        from services import manual_scan_callback_service as callback
        task = job.tasks[0]
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_visited_urls', filename='zap--zap-visited-urls.json',
                               payload=visited, settings=self.settings)
        return callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                                      report_kind='zap_report', filename='zap--zap-report.json', payload=report,
                                      exit_code=exit_code, settings=self.settings)

    def scan(self, definition, *, uris, visited=b'https://app.example.com/\n', override=None, exit_code=2):
        job = self.enqueue(definition, override=override)
        job, raw = self.start(job)
        self.deliver(job, raw, report=_zap(*uris), visited=visited, exit_code=exit_code)
        self.finish(job)
        return self.db.session.get(type(job), job.id)

    def finding(self, uri, project_id=None):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        query = (self.db.session.query(NativeFinding).join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                 .filter(NativeFinding.title == f'Issue at {uri}',
                         NativeEnvironment.product_id == (project_id or self.web)))
        return query.order_by(NativeFinding.id.desc()).first()

    def test_the_import_lands_in_the_definitions_stream(self):
        from models.native import NativeTest
        job = self.scan(self.define(), uris=['https://app.example.com/a'])
        found = self.finding('https://app.example.com/a')
        test = self.db.session.get(NativeTest, found.test_id)
        self.assertEqual((test.title, test.service, test.branch_tag, test.commit_hash),
                         ('DAST web-baseline', 'web', None, None))
        receipts = {r.report_kind: r for r in job.tasks[0].reports}
        self.assertEqual(receipts['zap_visited_urls'].status, 'stored')
        self.assertIsNotNone(receipts['zap_report'].result_test_import_id)
        self.assertEqual(job.tasks[0].status, 'succeeded')

    def test_only_a_completed_run_of_the_saved_target_with_a_visited_list_closes(self):
        definition = self.define()
        self.scan(definition, uris=['https://app.example.com/a', 'https://app.example.com/b'])
        b = self.finding('https://app.example.com/b')
        # Another path of the host: the saved stream, but nothing closes.
        self.scan(definition, uris=['https://app.example.com/a'], override='https://app.example.com/admin')
        self.db.session.refresh(b)
        self.assertIsNone(b.mitigated)
        # The saved target without its visited list: nothing closes.
        self.scan(definition, uris=['https://app.example.com/a'], visited=b'')
        self.db.session.refresh(b)
        self.assertIsNone(b.mitigated)
        # The saved target, completed, with the list (which visited /b): what it did not see again closes.
        self.scan(definition, uris=['https://app.example.com/a'],
                  visited=b'https://app.example.com/\nhttps://app.example.com/a\nhttps://app.example.com/b\n')
        self.db.session.refresh(b)
        self.assertIsNotNone(b.mitigated)
        self.assertIsNone(self.finding('https://app.example.com/a').mitigated)

    def test_the_close_rule_itself(self):
        saved = SimpleNamespace(config_snapshot={'dast_case': 'saved'})
        self.assertTrue(self.dast.closes_old_findings(saved, 2, b'<x/>', ['https://app.example.com/']))
        self.assertTrue(self.dast.closes_old_findings(saved, 0, b'<x/>', ['u']))
        for job, code, payload, visited in ((saved, 3, b'<x/>', ['u']), (saved, 78, b'', ['u']),
                                            (saved, 2, b'', ['u']), (saved, 2, b'<x/>', None),
                                            (saved, None, b'<x/>', ['u']),
                                            (SimpleNamespace(config_snapshot={'dast_case': 'path'}), 2, b'<x/>', ['u']),
                                            (SimpleNamespace(config_snapshot={'dast_case': 'host'}), 2, b'<x/>', ['u'])):
            self.assertFalse(self.dast.closes_old_findings(job, code, payload, visited))

    def test_the_visited_list_reaches_routing(self):
        from services.dast_route_service import save_route
        save_route(self.db.session, product_id=self.routed, host='app.example.com', path_prefix='/orders',
                   target_project_id=self.orders)
        self.db.session.commit()
        definition = self.define(name='front-baseline', env_id=self.front_env, project_id=self.front)
        job = self.scan(definition, uris=['https://app.example.com/orders/1', 'https://app.example.com/home'],
                        visited=b'https://app.example.com/orders/1\nhttps://app.example.com/home\n')
        self.assertIsNotNone(self.finding('https://app.example.com/orders/1', project_id=self.orders))
        self.assertIsNotNone(self.finding('https://app.example.com/home', project_id=self.front))
        from models.native import NativeTestImport
        receipt = next(r for r in job.tasks[0].reports if r.report_kind == 'zap_report')
        routing = self.db.session.get(NativeTestImport, receipt.result_test_import_id).routing
        self.assertTrue(routing['applied'])
        orders = [target for target in routing['targets'] if target.get('project_id') == self.orders]
        self.assertEqual(len(orders), 1)
        # The stored list was the import's visit evidence: the routed Project's target carries it.
        self.assertIn('visit_evidence', orders[0])

    def test_exit_codes_and_their_sentences(self):
        from services import manual_scan_callback_service as callback
        from services import scan_diagnostics_service as diagnostics
        self.assertFalse(callback._exit_code_is_failure('ZAP', 1))
        self.assertFalse(callback._exit_code_is_failure('ZAP', 2))
        self.assertTrue(callback._exit_code_is_failure('ZAP', 3))
        self.assertTrue(callback._exit_code_is_failure('ZAP', 78))
        self.assertIn('did not answer', diagnostics.ZAP_EXIT_CODES[78])
        job = self.enqueue(self.define())
        job, raw = self.start(job)
        task = job.tasks[0]
        callback.ingest_report(self.db.session, job_id=job.id, task_id=task.id, raw_token=raw, attempt=1,
                               report_kind='zap_report', filename='r', payload=b'', exit_code=78,
                               scanner_error='the target app.example.com did not answer', settings=self.settings)
        self.db.session.refresh(task)
        self.assertEqual(task.status, 'failed')
        self.assertEqual(task.exit_code, 78)


class PageTest(_Base):

    def setUp(self):
        super().setUp()
        from services.settings_service import SettingsService
        service = SettingsService()
        for key, value in RUN_SETTINGS.items():
            service.set(key, value)
        self.addCleanup(self._clear_settings)
        self.client = self.app.test_client()

    def _clear_settings(self):
        with self.app.app_context():
            with self.db.engine.begin() as conn:
                conn.execute(text('DELETE FROM system_setting WHERE key = ANY(:keys)'), {'keys': list(RUN_SETTINGS)})

    def login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    def test_run_scan_lists_the_definition_and_the_dast_page_shows_it(self):
        definition = self.define()
        self.login('b_maint')
        page = self.client.get('/scans/run').get_data(as_text=True)
        self.assertIn('data-dast-choices', page)
        self.assertIn(f'/scans/dast/run?definition_id={definition.id}', page)
        response = self.client.get(f'/scans/dast/run?definition_id={definition.id}')
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('DAST web-baseline', body)
        self.assertIn(TARGET, body)
        self.assertIn('data-check-key="zap_image"', body)
        self.assertIn('data-check-key="dast_hosts"', body)
        self.assertNotIn('data-check-key="clone_credential"', body)
        # Run now from the definitions list lands on the DAST page.
        redirect = self.client.get(f'/scans/run?definition_id={definition.id}&project_id={self.web}')
        self.assertEqual(redirect.status_code, 302)
        self.assertIn('/scans/dast/run', redirect.headers['Location'])

    def test_the_preview_states_each_case(self):
        definition = self.define()
        self.login('b_maint')
        for override, case in (('https://APP.example.com:443/', 'saved'), ('https://app.example.com/admin', 'path'),
                               ('https://other.example.com/', 'host')):
            response = self.client.post('/scans/dast/preview', data={'definition_id': definition.id,
                                                                     'override': override})
            body = self.client.get(response.headers['Location']).get_data(as_text=True)
            with self.subTest(case=case):
                self.assertIn(f'data-dast-effect="{case}"', body)
                if case == 'path':
                    # zap-baseline.py spiders the host: the sentence must not say the scan is limited to the path.
                    self.assertIn('may follow links across the whole host', body)
                    self.assertIn('not limited to that path', body)
                    self.assertNotIn('scans only', body)
        self.assertIn('separate stream', body)
        self.assertIn('Update the definition', body)
        bad = self.client.get(f'/scans/dast/run?definition_id={definition.id}&override=https://127.0.0.1/')
        self.assertIn('data-dast-override-error', bad.get_data(as_text=True))

    def test_a_developer_may_not_start_a_dast_scan(self):
        definition = self.define()
        self.login('b_dev')
        self.assertEqual(self.client.get(f'/scans/dast/run?definition_id={definition.id}').status_code, 403)
        self.assertEqual(self.client.post('/scans/dast/run', data={'definition_id': definition.id}).status_code, 403)
        self.assertNotIn('data-dast-choices', self.client.get('/scans/run').get_data(as_text=True))
        self.assertEqual(self.count('manual_scan_job'), 0)

    def test_run_and_the_scan_page_target_block(self):
        definition = self.define()
        self.login('b_maint')
        response = self.client.post('/scans/dast/run', data={'definition_id': definition.id,
                                                             'override': 'https://app.example.com/admin'})
        self.assertEqual(response.status_code, 302)
        from models.manual_scan import ManualScanJob
        job = self.db.session.query(ManualScanJob).one()
        self.assertEqual((job.kind, job.target_url), ('dast', 'https://app.example.com/admin'))
        body = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
        self.assertIn('data-dast-target', body)
        self.assertIn('https://app.example.com/admin', body)
        self.assertIn('data-dast-override', body)
        self.assertIn('may follow links across the whole host', body)
        self.assertNotIn('scans only /admin', body)
        self.assertNotIn('(whole repository)', body)
        live = self.client.get(f'/scans/{job.id}/live.json').get_json()
        self.assertNotIn('checkout', [stage['key'] for stage in live['stages']])
        zap = next(stage for stage in live['stages'] if stage['key'] == 'scanner-zap')
        self.assertEqual([step['key'] for step in zap['substages']], ['reachability', 'scan', 'report'])

    def test_readiness_without_the_zap_image(self):
        from services.scan_readiness_service import check_readiness
        definition = self.define()
        answer = check_readiness(self.db.session, environment=self.env_row(), settings=_settings(
            MANUAL_SCAN_IMAGE__ZAP=None), dast_definition=definition, client=_FakeK8s())
        rows = {row['key']: row for row in answer['checks']}
        self.assertEqual(rows['zap_image']['status'], 'blocked')
        self.assertIn('MANUAL_SCAN_IMAGE__ZAP', rows['zap_image']['detail'])
        self.assertEqual(rows['dast_hosts']['status'], 'ready')
        self.assertNotIn('repository', rows)
        repo = check_readiness(self.db.session, settings=_settings(MANUAL_SCAN_IMAGE__ZAP=None), client=_FakeK8s())
        self.assertEqual({row['key']: row['status'] for row in repo['checks']}['zap_image'], 'warning')
        self.hosts.set_disabled(self.db.session, self.user('b_owner'), next(
            r.id for r in self.hosts.list_product_rows(self.db.session, self.shop) if r.host == 'app.example.com'), True)
        answer = check_readiness(self.db.session, environment=self.env_row(), settings=self.settings,
                                 dast_definition=definition, client=_FakeK8s())
        self.assertEqual({row['key']: row['status'] for row in answer['checks']}['dast_hosts'], 'warning')


if __name__ == '__main__':
    unittest.main()
