"""DAST-20-C: starting a saved DAST (ZAP) definition from CI, through the token API. Against PostgreSQL.

Plan: internal plan DAST-20 (section 1.5, part C of section 9); owner decision Q2 (maintainers, owners and
staff start a DAST scan, developers do not). Not run on a laptop: the VM runs it.

- `POST /api/v3/scans/` with `definition=<name or id>` of a ZAP definition: `ref` absent or empty, 201 with `target` = the
  host only; a `ref` with a value is a 400 naming the field, `image_ref` and `image_registry_id` are 400; a repository
  definition still needs its `ref` and its answer has `target` null;
- who may start one: an administrator's token and a maintainer's or owner's self-service token do; a developer's
  self-service token is a 403 (and starts a repository scan as before); the maker's level is read on every call;
- the token's scope and the allow-list apply as on the run page: another Project's definition is a 404, a host that left
  the list since the definition was saved a 422, a second DAST scan of one host a 409, no ZAP image a 422; nothing is queued by any refusal;
- what the API shows of the job: the host in `target`, no address with a path in the answer, the status call or the
  audit row; `GET /api/v3/scans/definitions/` lists ZAP definitions;
- the job contract: `ref` and `commit_sha` nullable, `target` documented, and both documents describe the DAST start.
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from models import db
from models.dashboard import AuditLog
from models.manual_scan import ManualScanJob, ScanDefinition
from models.native import NativeEnvironment, NativeProject, NativeProjectMember
from services import api_v3_contract as contract
from services import dast_scan_host_service as hosts
from services import manual_scan_service as ms
from services import rate_limiter
from services import scan_definition_service as sds
from services.api_token_service import generate_api_token
from tests.manual_scan_test_utils import ManualScanTestBase

ROOT = Path(__file__).resolve().parent.parent
START = '/api/v3/scans/'
LISTING = '/api/v3/scans/definitions/'
HOST = 'app.example.com'
SECRET_PATH = '/shop/internal-path-7f3a/'
TARGET = f'https://{HOST}{SECRET_PATH}'
ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy@sha256:' + 'e' * 64


class DastBase(ManualScanTestBase):
    """A Project with a repository Environment, a DAST Environment without one, a saved passive ZAP definition on the
    host list, and ZAP set up (image and scanner list). Shared with the schedule tests."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,ZAP')
        env = patch.dict(os.environ, {'MANUAL_SCAN_IMAGE__ZAP': ZAP_IMAGE})
        env.start()
        self.addCleanup(env.stop)
        rate_limiter.limiter.reset()
        dispatch = patch('services.scan_runner_service.dispatch_job', return_value={'dispatched': False})
        dispatch.start()
        self.addCleanup(dispatch.stop)
        self.admin = self.make_user('dast-admin', role='admin')
        self.developer = self.make_user('dast-dev')
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.developer.id,
                                           access_level='developer'))
        self.dast_env = NativeEnvironment(name='DAST Baseline', product_id=self.project.id)     # no repository
        self.second_env = NativeEnvironment(name='DAST Staging', product_id=self.project.id)
        db.session.add_all([self.dast_env, self.second_env])
        db.session.commit()
        hosts.add_host(db.session, self.admin, product_type_id=self.portfolio.id, host=HOST)
        self._tokens = 0
        self.definition = self.zap_definition()

    def tearDown(self):
        rate_limiter.limiter.reset()
        super().tearDown()

    def zap_definition(self, name='dast-dev', environment=None, target=TARGET, project_id=None, **options):
        options['target_url'] = target
        return sds.create_definition(
            db.session, self.admin, project_id=project_id or self.project.id, name=name, scanner='ZAP',
            environment_id=(environment or self.dast_env).id, options=options,
            confirm_active=options.get('mode') == 'active')

    def token(self, scopes='scan', **kwargs):
        self._tokens += 1
        _, raw = generate_api_token(f'ci-{self._tokens}', scopes=scopes, **kwargs)
        db.session.commit()
        return raw

    def admin_token(self, scopes='scan'):
        """A token an administrator made: not bound to a person."""
        return self.token(scopes, project_ids=[self.project.id])

    def self_service_token(self, user, scopes='scan'):
        return self.token(scopes, project_ids=[self.project.id], self_service=True, created_by_user_id=user.id,
                          expires_at=datetime.now(timezone.utc) + timedelta(days=30))

    def fresh(self):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user', 'upload_rejection_token'):
            g.pop(key, None)

    def post(self, raw, url=START, payload=None, **body):
        self.fresh()
        if payload is None:
            payload = {'environment_id': self.dast_env.id, 'definition': 'dast-dev'}
            payload.update(body)
        headers = {'Authorization': f'Token {raw}'} if raw else {}
        return self.client.post(url, data=json.dumps(payload), content_type='application/json', headers=headers)

    def get(self, raw, url):
        self.fresh()
        return self.client.get(url, headers={'Authorization': f'Token {raw}'})

    def jobs(self):
        return db.session.query(ManualScanJob).count()


class StartDastDefinitionTest(DastBase):

    def test_a_zap_definition_starts_without_a_ref_and_the_answer_names_the_host_only(self):
        response = self.post(self.admin_token())
        self.assertEqual(response.status_code, 201, response.get_json())
        body = response.get_json()
        self.assertEqual((body['ref'], body['commit_sha'], body['target'], body['scanners'], body['trigger_source']),
                         (None, None, HOST, ['ZAP'], 'API'))
        self.assertEqual(body['definition'], {'id': self.definition.id, 'name': 'dast-dev', 'version': 1,
                                              'source': 'project'})
        job = db.session.get(ManualScanJob, body['id'])
        self.assertEqual((job.kind, job.target_host, job.target_url, job.ref), ('dast', HOST, TARGET, None))
        # The address with its path is never in what the API returns.
        text = json.dumps(body)
        self.assertNotIn(SECRET_PATH, text)
        self.assertNotIn(TARGET, text)
        self.assertNotIn('target_url', body['config_snapshot'].get('definition_options', {}))
        for key in ('dast_target_url', 'dast_saved_url', 'zap_target_url'):
            self.assertNotIn(key, body['config_snapshot'])

    def test_the_id_works_and_an_empty_or_missing_ref_is_the_same(self):
        raw = self.admin_token()
        by_id = self.post(raw, payload={'environment_id': self.dast_env.id, 'definition': self.definition.id,
                                        'ref': ''})
        self.assertEqual(by_id.status_code, 201, by_id.get_json())
        blank = self.post(raw, payload={'environment_id': self.second_env.id, 'definition': 'dast-dev', 'ref': '  '})
        # One scan per Environment, and the definition is bound to the first: the second Environment is refused as a
        # definition of another Environment, never as a ref.
        self.assertEqual(blank.status_code, 422, blank.get_json())
        self.assertNotIn('ref', blank.get_json()['detail'])

    def test_a_ref_with_a_value_is_refused_not_ignored(self):
        before = self.jobs()
        response = self.post(self.admin_token(), ref='main')
        self.assertEqual(response.status_code, 400, response.get_json())
        self.assertEqual(response.get_json()['field'], 'ref')
        self.assertIn('not a branch', response.get_json()['detail'])
        self.assertEqual(self.jobs(), before)

    def test_image_fields_do_not_apply_to_a_dast_definition(self):
        raw = self.admin_token()
        for extra in ({'image_ref': 'registry.example/app@sha256:' + 'a' * 64}, {'image_registry_id': 'none'}):
            with self.subTest(extra=extra):
                response = self.post(raw, **extra)
                self.assertEqual(response.status_code, 400, response.get_json())
                self.assertIn('DAST', response.get_json()['detail'])
        self.assertEqual(self.jobs(), 0)

    def test_scanner_scope_and_rulesets_stay_refused_beside_a_definition(self):
        response = self.post(self.admin_token(), scanner='ZAP')
        self.assertEqual(response.status_code, 400)
        self.assertIn('one source', response.get_json()['detail'])

    def test_a_repository_definition_still_needs_its_ref_and_has_no_target(self):
        sds.create_definition(db.session, self.admin, project_id=self.project.id, name='trivy-default',
                              scanner='Trivy', options={})
        raw = self.admin_token()
        refused = self.post(raw, payload={'environment_id': self.environment.id, 'definition': 'trivy-default'})
        self.assertEqual((refused.status_code, refused.get_json()['detail']), (400, 'ref is required.'))
        started = self.post(raw, payload={'environment_id': self.environment.id, 'definition': 'trivy-default',
                                          'ref': 'main'})
        self.assertEqual(started.status_code, 201, started.get_json())
        self.assertIsNone(started.get_json()['target'])
        self.assertEqual(started.get_json()['ref'], 'main')

    def test_the_audit_row_names_the_token_and_the_host_but_not_the_path(self):
        self.post(self.admin_token())
        row = (db.session.query(AuditLog).filter(AuditLog.action == 'api_manual_scan_triggered')
               .order_by(AuditLog.id.desc()).first())
        self.assertIsNotNone(row)
        self.assertIn('ci-1', row.detail)
        self.assertIn(f'target host {HOST} (passive)', row.detail)
        self.assertNotIn(SECRET_PATH, row.detail)

    def test_the_status_call_shows_the_host_and_no_path(self):
        raw = self.admin_token('scan,read')
        job_id = self.post(raw).get_json()['id']
        body = self.get(raw, f'{START}{job_id}/').get_json()
        self.assertEqual((body['target'], body['ref']), (HOST, None))
        self.assertNotIn(SECRET_PATH, json.dumps(body))

    def test_the_definitions_list_has_the_zap_definition(self):
        rows = self.get(self.admin_token(), LISTING).get_json()['results']
        row = next(item for item in rows if item['name'] == 'dast-dev')
        self.assertEqual((row['scanner'], row['environment_id'], row['source']),
                         ('ZAP', self.dast_env.id, 'project'))
        self.assertNotIn(SECRET_PATH, json.dumps(rows))
        listed, total = sds.list_for_api(db.session, None, limit=50, offset=0)
        self.assertEqual([r[0].name for r in listed], ['dast-dev'])


class WhoMayStartTest(DastBase):

    def grant(self, user, level):
        member = (db.session.query(NativeProjectMember)
                  .filter_by(product_id=self.project.id, user_id=user.id).first())
        if member is None:
            member = NativeProjectMember(product_id=self.project.id, user_id=user.id, access_level=level)
            db.session.add(member)
        member.access_level = level
        db.session.commit()

    def test_a_developers_token_cannot_start_a_dast_scan(self):
        raw = self.self_service_token(self.developer)
        response = self.post(raw)
        self.assertEqual(response.status_code, 403, response.get_json())
        self.assertIn('cannot start a DAST scan', response.get_json()['detail'])
        self.assertEqual(self.jobs(), 0)

    def test_the_same_developers_token_still_starts_a_repository_scan(self):
        sds.create_definition(db.session, self.admin, project_id=self.project.id, name='trivy-default',
                              scanner='Trivy', options={})
        raw = self.self_service_token(self.developer)
        response = self.post(raw, payload={'environment_id': self.environment.id,
                                           'definition': 'trivy-default', 'ref': 'main'})
        self.assertEqual(response.status_code, 201, response.get_json())

    def test_a_maintainers_and_staffs_self_service_tokens_start_one(self):
        raw = self.self_service_token(self.maintainer)
        self.assertEqual(self.post(raw).status_code, 201)
        self.assertEqual(self.jobs(), 1)

    def test_a_staff_makers_token_starts_one(self):
        raw = self.self_service_token(self.admin)
        response = self.post(raw)
        self.assertEqual(response.status_code, 201, response.get_json())

    def test_the_makers_level_is_read_on_every_call(self):
        raw = self.self_service_token(self.maintainer)
        self.grant(self.maintainer, 'developer')
        response = self.post(raw)
        self.assertEqual(response.status_code, 403, response.get_json())
        self.assertEqual(self.jobs(), 0)

    def test_the_decision_function_matches(self):
        from services import dast_scan_service as dast
        from models.dashboard import ApiToken
        by_name = {}
        for name, user in (('dev', self.developer), ('maint', self.maintainer), ('admin', self.admin)):
            self.self_service_token(user)
            by_name[name] = db.session.query(ApiToken).order_by(ApiToken.id.desc()).first()
        self.assertFalse(dast.token_can_start(by_name['dev'], self.project.id))
        self.assertTrue(dast.token_can_start(by_name['maint'], self.project.id))
        self.assertTrue(dast.token_can_start(by_name['admin'], self.project.id))
        self.admin_token()
        self.assertTrue(dast.token_can_start(db.session.query(ApiToken).order_by(ApiToken.id.desc()).first(),
                                             self.project.id))
        self.assertFalse(dast.token_can_start(None, self.project.id))


class ScopeAndLimitsTest(DastBase):

    def test_another_projects_token_reads_the_environment_as_missing(self):
        other_portfolio = self.portfolio
        other = NativeProject(name='other-service', prod_type_id=other_portfolio.id)
        db.session.add(other)
        db.session.commit()
        raw = self.token(project_ids=[other.id])
        response = self.post(raw)
        self.assertEqual(response.status_code, 404, response.get_json())
        self.assertEqual(self.jobs(), 0)

    def test_a_definition_of_another_project_reads_as_missing(self):
        other = NativeProject(name='other-service', prod_type_id=self.portfolio.id)
        db.session.add(other)
        db.session.flush()
        other_env = NativeEnvironment(name='DAST Baseline', product_id=other.id)
        db.session.add(other_env)
        db.session.commit()
        self.zap_definition(name='foreign-dast', environment=other_env, project_id=other.id)
        response = self.post(self.admin_token(), definition='foreign-dast')
        self.assertEqual((response.status_code, response.get_json()), (404, {'detail': 'Scan definition not found.'}))

    def test_a_host_removed_from_the_list_after_the_definition_was_saved_is_refused(self):
        # A definition cannot be saved for an unlisted host (DAST-20-A), so the host leaves the list afterwards.
        row = next(r for r in hosts.list_product_rows(db.session, self.portfolio.id) if r.host == HOST)
        hosts.set_disabled(db.session, self.admin, row.id, True)
        response = self.post(self.admin_token())
        self.assertEqual(response.status_code, 422, response.get_json())
        self.assertEqual(self.jobs(), 0)

    def test_a_second_dast_scan_of_one_host_is_a_conflict(self):
        self.zap_definition(name='staging', environment=self.second_env)
        raw = self.admin_token()
        self.assertEqual(self.post(raw).status_code, 201)
        second = self.post(raw, environment_id=self.second_env.id, definition='staging')
        self.assertEqual(second.status_code, 409, second.get_json())
        self.assertIn(HOST, second.get_json()['detail'])
        self.assertEqual(self.jobs(), 1)

    def test_without_the_zap_image_nothing_runs(self):
        with patch.dict(os.environ, {'MANUAL_SCAN_IMAGE__ZAP': ''}):
            response = self.post(self.admin_token())
        self.assertEqual(response.status_code, 422, response.get_json())
        self.assertEqual(self.jobs(), 0)

    def test_an_active_definition_runs_only_for_its_confirmed_host(self):
        hosts.add_host(db.session, self.admin, product_type_id=self.portfolio.id, host='active.example.com',
                       active_allowed=True)
        self.zap_definition(name='active-dev', environment=self.second_env, target='https://active.example.com/',
                            mode='active')
        response = self.post(self.admin_token(), environment_id=self.second_env.id, definition='active-dev')
        self.assertEqual(response.status_code, 201, response.get_json())
        job = db.session.get(ManualScanJob, response.get_json()['id'])
        self.assertEqual(job.config_snapshot['zap_mode'], 'active')
        self.assertTrue(job.config_snapshot['dast_active_allowed'])


class ContractTest(DastBase):

    def test_the_job_contract_has_a_nullable_ref_and_a_target(self):
        schemas = contract.openapi()['components']['schemas']
        for name in ('ScanJob', 'ScanJobDetail'):
            properties = schemas[name]['properties']
            with self.subTest(name):
                self.assertEqual(properties['ref']['type'], ['string', 'null'])
                self.assertEqual(properties['commit_sha']['type'], ['string', 'null'])
                self.assertEqual(properties['target']['type'], ['string', 'null'])
        self.assertIn('DAST', schemas['ScanRequest']['properties']['ref']['description'])
        for code in ('400', '403', '409', '422'):
            self.assertIn('DAST', contract.SCAN_START_RESPONSES[code], code)
        from openapi_spec_validator import validate
        validate(contract.openapi())

    def test_a_job_body_has_every_documented_property_for_a_dast_job_too(self):
        raw = self.admin_token('scan,read')
        job_id = self.post(raw).get_json()['id']
        body = self.get(raw, f'{START}{job_id}/').get_json()
        self.assertEqual(set(body), set(contract.openapi()['components']['schemas']['ScanJobDetail']['properties']))

    def test_both_documents_describe_the_dast_start(self):
        for name, heading, marker in (('import-api-v3.md', '### DAST scan definitions', 'not a branch'),
                                      ('import-api-v3.tr.md', '### DAST tarama tanımları {#dast-scan-definitions}',
                                       'developer'),):
            text = (ROOT / 'docs' / name).read_text(encoding='utf-8')
            with self.subTest(name):
                self.assertIn(heading, text)
                self.assertIn('"scanner": "ZAP"', text)
                self.assertIn('"definition": "dast-dev"', text)
                self.assertIn(marker, text)
                self.assertNotIn('/api/v2', text)


class GeneratorVariantTest(DastBase):
    """The CI generator's ZAP variant: one `secops_scan_trigger` call, no ref, every value checked and quoted."""

    def identity(self, **changes):
        from types import SimpleNamespace
        values = {'product_name': 'DemoPortfolio', 'project_name': 'demo-service', 'environment': 'DAST Baseline'}
        values.update(changes)
        return SimpleNamespace(**values)

    def test_the_variant_is_one_trigger_line_without_a_ref(self):
        from services import ci_scan_trigger
        result = ci_scan_trigger.zap_platform_run(identity=self.identity(), definition='dast-dev')
        lines = [line for line in result.text.split('\n') if line and not line.startswith('#')]
        self.assertEqual(lines, ['secops_scan_trigger "product_name=DemoPortfolio" "project_name=demo-service" '
                                 '"environment=DAST Baseline" "definition=dast-dev"'])
        self.assertNotIn('ref', ' '.join(lines))
        self.assertFalse(result.close_old_findings)

    def test_values_are_quoted_literally_and_checked(self):
        from services import ci_generator as gen
        from services import ci_scan_trigger
        text = ci_scan_trigger.zap_platform_run(identity=self.identity(project_name='a"b$c`d\\e'),
                                                definition='dast-dev').text
        self.assertIn('"project_name=a\\"b\\$c\\`d\\\\e"', text)
        for bad in ({'environment': ''}, {'product_name': 'line\nbreak'}, {'project_name': 'glpat-' + 'a' * 30}):
            with self.subTest(bad=bad), self.assertRaises(gen.GeneratorError):
                ci_scan_trigger.zap_platform_run(identity=self.identity(**bad), definition='dast-dev')
        for name in ('', 'bad name', 'x;rm', '-lead'):
            with self.subTest(name=name), self.assertRaises(gen.GeneratorError):
                ci_scan_trigger.zap_platform_run(identity=self.identity(), definition=name)

    def test_the_gitlab_job_calls_a_dast_definition_without_a_ref(self):
        from services import ci_scan_trigger
        plain = ci_scan_trigger.gitlab_ci_snippet('https://secops.example.com', 42, ['semgrep-go'])
        self.assertNotIn('start_dast_scan', plain)
        both = ci_scan_trigger.gitlab_ci_snippet('https://secops.example.com', 42, ['semgrep-go', 'dast-dev'],
                                                 dast_definitions=['DAST-dev'])
        self.assertIn("start_scan 'semgrep-go'", both)
        self.assertIn("start_dast_scan 'dast-dev'", both)
        body = both.split('start_dast_scan() {', 1)[1].split("start_dast_scan 'dast-dev'", 1)[0]
        self.assertNotIn('ref', body.replace('refused', ''))
        self.assertIn('"definition', body)
