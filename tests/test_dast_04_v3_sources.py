"""DAST-04 part 5 (S3): routing sources sent from CI through the v3 API, and the CI generator's recipe for it.

- `POST /api/v3/dast-route-sources/` is the CI form of loading a file on the Suggestions tab: the same parser
  (`dast_route_sources.parse_source`), the same limits, the same storing path (`store_source`: fingerprint, supersede,
  audit). The row's `origin` is `ci` and its label the uploaded file's name; it writes no rule.
- The token needs the `import` scope and must cover the Product (all projects, the Product, or one of its Projects);
  a Product outside its scope is a 403 whether it exists or not (TOK-01 K7). The answer is counts only.
- 201 stored, 200 the same content again (nothing written), 400 a field or a file the parser refuses, 413 a file over
  `SOURCE_MAX_BYTES`, 422 an unknown Product (a token that covers everything) or a `kind` the file does not hold.
- The contract (`services/api_v3_contract.py`) and `docs/import-api-v3.md` describe exactly this endpoint.
- The CI recipe "Kubernetes routing manifests" (`ci_recipes.ROUTING_RECIPE`) runs `kubectl get ingress,httproute -A
  -o json` and sends the file with `kind=k8s`; the generator writes it for a shell, curl, GitLab CI and GitHub Actions.
"""
import io
import json
import os
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import yaml

from tests import pg_support
from tests.cigen_support import DASH, Sandbox, form_strings

URL = '/api/v3/dast-route-sources/'
SHARED_KEY = 'dast04-part5-shared-key'
FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'dast_route_sources'
DOC = Path(__file__).resolve().parent.parent / 'docs' / 'import-api-v3.md'
CIGEN = Path(__file__).resolve().parent / 'fixtures' / 'cigen'
BASE_URL = 'https://secops.example.com'
SITE = 'Example Site'

INGRESS = {'apiVersion': 'networking.k8s.io/v1', 'kind': 'Ingress',
           'metadata': {'name': 'shop', 'namespace': 'shop',
                        'annotations': {'kubectl.kubernetes.io/last-applied-configuration': 'CANARY-annotation'}},
           'spec': {'tls': [{'hosts': ['app.example.com'], 'secretName': 'CANARY-tls'}],
                    'rules': [{'host': 'app.example.com', 'http': {'paths': [
                        {'path': '/api/billing', 'pathType': 'Prefix',
                         'backend': {'service': {'name': 'billing-svc', 'port': {'number': 80}}}}]}}]}}
HTTPROUTE = {'apiVersion': 'gateway.networking.k8s.io/v1', 'kind': 'HTTPRoute',
             'metadata': {'name': 'users', 'namespace': 'shop'},
             'spec': {'hostnames': ['app.example.com'],
                      'rules': [{'matches': [{'path': {'type': 'PathPrefix', 'value': '/api/users'}}],
                                 'backendRefs': [{'name': 'users-svc', 'port': 8080}]}]}}
SECRET = {'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': 'db'}, 'data': {'password': 'CANARY-secret'}}


def k8s_list(*items) -> bytes:
    """What `kubectl get ingress,httproute -A -o json` prints."""
    return json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': list(items), 'metadata': {}}).encode()


class V3SourcesSetup(unittest.TestCase):
    """Product `shop` (shop-billing, shop-users) and Product `other` (other-api); tokens are made per test."""

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        os.environ['API_KEY'] = SHARED_KEY
        self.addCleanup(os.environ.pop, 'API_KEY', None)
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models.native import NativeProduct, NativeProject
        self.shop, self.other = NativeProduct(name='shop'), NativeProduct(name='other')
        db.session.add_all([self.shop, self.other])
        db.session.flush()
        self.billing, self.users = (NativeProject(name=n, prod_type_id=self.shop.id)
                                    for n in ('shop-billing', 'shop-users'))
        self.other_api = NativeProject(name='other-api', prod_type_id=self.other.id)
        db.session.add_all([self.billing, self.users, self.other_api])
        db.session.commit()

    # -- helpers ---------------------------------------------------------------------------------------------------

    def token(self, scopes='read,import,gate', **scope):
        from services.api_token_service import generate_api_token
        self._tokens = getattr(self, '_tokens', 0) + 1
        name = 'ci routes' if self._tokens == 1 else f'ci routes {self._tokens}'      # names are unique
        row, raw = generate_api_token(name, scopes=scopes, created_by_email='ci@dast04.test', **scope)
        self.db.session.commit()
        return row, raw

    def post(self, token, data=None, *, content=None, filename='k8s-routes.json', **fields):
        if data is None:
            data = {'product_name': 'shop', **fields}
            if content is not None:
                data['file'] = (io.BytesIO(content), filename)
        headers = {'Authorization': f'Token {token}'} if token else {}
        return self.client.post(URL, data=data, content_type='multipart/form-data', headers=headers)

    def sources(self):
        from models.native import NativeDastRouteSource
        self.db.session.expire_all()
        return self.db.session.query(NativeDastRouteSource).order_by(NativeDastRouteSource.id).all()

    def audits(self, action='dast_route_source_load'):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id).all()

    def rule_count(self):
        from models.native import NativeDastRoute
        return self.db.session.query(NativeDastRoute).count()

    def assert_nothing_written(self):
        self.assertEqual(self.sources(), [])
        self.assertEqual(self.audits(), [])


class SubmitTest(V3SourcesSetup):

    def test_201_stores_the_rows_as_a_ci_source_audits_it_and_writes_no_rule(self):
        row, raw = self.token(all_projects=True)
        before = self.rule_count()
        resp = self.post(raw, content=k8s_list(INGRESS, SECRET))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        body = resp.get_json()
        self.assertEqual(body, {'stored': True, 'kind': 'ingress', 'entries': 1, 'warnings': 1, 'superseded': 0})
        _validator('RouteSourceResult').validate(body)
        (source,) = self.sources()
        self.assertEqual((source.product_id, source.kind, source.origin, source.label, source.project_id,
                          source.entry_count), (self.shop.id, 'ingress', 'ci', 'k8s-routes.json', None, 1))
        self.assertEqual(source.entries[0]['host'], 'app.example.com')
        self.assertEqual(source.entries[0]['path'], '/api/billing')
        self.assertEqual(source.created_by, f'token #{row.id} (ci routes, {row.token_prefix}...)')
        (audit,) = self.audits()
        self.assertEqual((audit.target_type, audit.target_id), ('dast_route_source', str(source.id)))
        self.assertIn(', ci', audit.detail)
        self.assertEqual((audit.actor_type, audit.api_token_id), ('api_token', row.id))
        self.assertEqual(self.rule_count(), before)
        # The parser read nothing it should not: no canary in the row, the audit or the answer.
        stored = json.dumps({'label': source.label, 'entries': source.entries, 'warnings': source.warnings})
        for text in (stored, audit.detail, resp.get_data(as_text=True)):
            self.assertNotIn('CANARY', text)

    def test_the_same_file_again_is_a_replay_200_and_a_changed_one_supersedes(self):
        _row, raw = self.token(all_projects=True)
        self.assertEqual(self.post(raw, content=k8s_list(INGRESS)).status_code, 201)
        again = self.post(raw, content=k8s_list(INGRESS))
        self.assertEqual(again.status_code, 200, again.get_json())
        self.assertEqual(again.get_json(), {'stored': False, 'kind': 'ingress', 'entries': 1, 'warnings': 0,
                                            'superseded': 0})
        _validator('RouteSourceResult').validate(again.get_json())
        self.assertEqual(len(self.sources()), 1)
        self.assertEqual(len(self.audits()), 1, 'a replay writes no audit row either')
        changed = dict(INGRESS, metadata={'name': 'shop-2', 'namespace': 'shop'})
        resp = self.post(raw, content=k8s_list(changed))
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.get_json()['superseded'], 1)
        first, second = self.sources()
        self.assertIsNotNone(first.superseded_at)
        self.assertIsNone(second.superseded_at)
        # Another file name is another source: both stay current.
        self.assertEqual(self.post(raw, content=k8s_list(HTTPROUTE), filename='edge-routes.json').status_code, 201)
        self.assertEqual(sorted(s.label for s in self.sources() if s.superseded_at is None),
                         ['edge-routes.json', 'k8s-routes.json'])

    def test_kind_k8s_keeps_one_source_whether_or_not_the_list_holds_httproutes(self):
        _row, raw = self.token(all_projects=True)
        first = self.post(raw, content=k8s_list(INGRESS), kind='k8s')
        self.assertEqual(first.status_code, 201, first.get_json())
        self.assertEqual(first.get_json()['kind'], 'k8s')
        both = self.post(raw, content=k8s_list(INGRESS, HTTPROUTE), kind='k8s')
        self.assertEqual(both.status_code, 201, both.get_json())
        self.assertEqual((both.get_json()['kind'], both.get_json()['entries'], both.get_json()['superseded']),
                         ('k8s', 2, 1))
        self.assertEqual([s.kind for s in self.sources() if s.superseded_at is None], ['k8s'])
        # Without `kind`, the file says what it is.
        openapi = self.post(raw, content=(FIXTURES / 'openapi-3.0.yaml').read_bytes(), filename='openapi.yaml')
        self.assertEqual((openapi.status_code, openapi.get_json()['kind']), (201, 'openapi'))
        self.assertEqual(self.post(raw, content=(FIXTURES / 'openapi-3.1.json').read_bytes(), filename='o.json',
                                   kind='openapi').status_code, 201)

    def test_a_kind_the_file_does_not_hold_and_an_unknown_kind_are_422_and_write_nothing(self):
        _row, raw = self.token(all_projects=True)
        for kind, content in (('openapi', k8s_list(INGRESS)), ('httproute', k8s_list(INGRESS)),
                              ('ingress', k8s_list(INGRESS, HTTPROUTE)),
                              ('k8s', (FIXTURES / 'openapi-3.0.yaml').read_bytes()), ('ingresses', k8s_list(INGRESS)),
                              ('', k8s_list(INGRESS))):
            with self.subTest(kind=kind):
                resp = self.post(raw, content=content, kind=kind)
                self.assertEqual(resp.status_code, 422, resp.get_json())
                self.assertEqual(resp.get_json()['field'], 'kind')
                _validator('Error').validate(resp.get_json())
        self.assert_nothing_written()

    def test_400_for_fields_and_for_a_file_the_parser_refuses(self):
        _row, raw = self.token(all_projects=True)
        missing = self.post(raw, {'file': (io.BytesIO(k8s_list(INGRESS)), 'r.json')})
        self.assertEqual((missing.status_code, missing.get_json()['missing_fields']), (400, ['product_name']))
        no_file = self.post(raw, {'product_name': 'shop'})
        self.assertEqual((no_file.status_code, no_file.get_json()['missing_fields']), (400, ['file']))
        unknown = self.post(raw, {'product_name': 'shop', 'project_name': 'shop-users',
                                  'file': (io.BytesIO(k8s_list(INGRESS)), 'r.json')})
        self.assertEqual((unknown.status_code, unknown.get_json()['unknown_fields']), (400, ['project_name']))
        self.assertEqual(unknown.get_json()['accepted'], ['product_name', 'kind', 'file'])
        as_text = self.post(raw, {'product_name': 'shop', 'file': 'k8s-routes.json'})
        self.assertEqual((as_text.status_code, as_text.get_json()['field']), (400, 'file'))
        self.assertIn('file=@', as_text.get_json()['detail'])
        for content, said in ((b'items: [\n', 'YAML'), (b'!!python/object:os.system x\n', 'tag'),
                              (k8s_list(SECRET), 'skipped unread'), (b'', 'empty')):
            with self.subTest(said=said):
                resp = self.post(raw, content=content)
                self.assertEqual(resp.status_code, 400, resp.get_json())
                self.assertIn(said, resp.get_json()['detail'])
                self.assertNotIn('CANARY', resp.get_data(as_text=True))
                _validator('Error').validate(resp.get_json())
        self.assert_nothing_written()

    def test_413_on_the_declared_length_and_on_the_file_itself(self):
        from services import dast_route_sources as sources
        _row, raw = self.token(all_projects=True)
        padding = b' ' * (sources.SOURCE_MAX_BYTES + 1 - len(k8s_list(INGRESS)))
        just_over = self.post(raw, content=k8s_list(INGRESS) + padding)
        self.assertEqual(just_over.status_code, 413, just_over.get_json())
        self.assertIn('2 MiB', just_over.get_json()['detail'])
        far_over = self.post(raw, content=b' ' * (sources.SOURCE_MAX_BYTES + 512 * 1024))
        self.assertEqual(far_over.status_code, 413)
        _validator('Error').validate(far_over.get_json())
        at_limit = self.post(raw, content=k8s_list(INGRESS) + padding[:-1])
        self.assertEqual(at_limit.status_code, 201, at_limit.get_json())
        self.assertEqual(len(self.sources()), 1)


class TokenScopeTest(V3SourcesSetup):

    def test_no_token_and_a_token_without_the_import_scope(self):
        self.assertEqual(self.post(None, content=k8s_list(INGRESS)).status_code, 401)
        self.assertEqual(self.post('sec_live_wrong', content=k8s_list(INGRESS)).status_code, 401)
        _row, read_only = self.token(scopes='read', all_projects=True)
        resp = self.post(read_only, content=k8s_list(INGRESS))
        self.assertEqual(resp.status_code, 403)
        self.assertIn("'import'", resp.get_json()['detail'])
        self.assert_nothing_written()

    def test_a_token_scoped_to_one_project_of_the_product_or_to_the_product_may_send(self):
        _row, project_token = self.token(project_ids=[self.users.id])
        self.assertEqual(self.post(project_token, content=k8s_list(INGRESS)).status_code, 201)
        _row, product_token = self.token(portfolio_ids=[self.shop.id])
        self.assertEqual(self.post(product_token, content=k8s_list(HTTPROUTE), filename='edge.json').status_code, 201)
        self.assertEqual({s.product_id for s in self.sources()}, {self.shop.id})

    def test_a_product_outside_the_token_is_403_whether_it_exists_or_not(self):
        _row, raw = self.token(project_ids=[self.other_api.id])
        outside = self.post(raw, content=k8s_list(INGRESS))
        unknown = self.post(raw, content=k8s_list(INGRESS), product_name='shopp')
        self.assertEqual((outside.status_code, unknown.status_code), (403, 403))
        self.assertEqual(outside.get_json(), unknown.get_json(), 'the answer does not say whether shop exists')
        self.assertEqual(outside.get_json(), {'detail': 'Token is not scoped to this product.'})
        self.assertNotIn('shop', json.dumps(unknown.get_json()['detail'].replace('this product', '')))
        _row, empty = self.token()
        self.assertEqual(self.post(empty, content=k8s_list(INGRESS)).status_code, 403)
        self.assert_nothing_written()

    def test_an_unknown_product_is_422_with_suggestions_for_a_token_that_covers_everything(self):
        _row, raw = self.token(all_projects=True)
        resp = self.post(raw, content=k8s_list(INGRESS), product_name='shopp')
        self.assertEqual(resp.status_code, 422, resp.get_json())
        self.assertEqual((resp.get_json()['field'], resp.get_json()['suggestions']), ('product_name', ['shop']))
        self.assert_nothing_written()

    def test_the_shared_api_key_sends_as_the_legacy_key(self):
        resp = self.post(SHARED_KEY, content=k8s_list(INGRESS))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        (source,) = self.sources()
        self.assertTrue(source.created_by.startswith('legacy API key'), source.created_by)


# -- the contract ------------------------------------------------------------------------------------------------------

def _validator(schema_name):
    from jsonschema import Draft202012Validator
    from services import api_v3_contract as contract
    doc = contract.openapi()
    return Draft202012Validator({'$ref': f'#/components/schemas/{schema_name}', 'components': doc['components']})


def _doc_section(heading):
    text = DOC.read_text()
    lines = text.splitlines()
    out = []
    for line in lines[lines.index(heading) + 1:]:
        if line.startswith('## ') or line.startswith('# '):
            break
        out.append(line)
    return '\n'.join(out)


class ContractTest(unittest.TestCase):

    def setUp(self):
        from services import api_v3_contract as contract
        self.contract = contract
        self.doc = contract.openapi(server_url=BASE_URL, version='0.8.2')
        self.operation = self.doc['paths'][contract.ROUTE_SOURCES_PATH]['post']

    def test_the_path_and_its_fields_are_the_ones_the_endpoint_reads(self):
        from services import dast_route_source_ci as ci
        from services import dast_route_sources as sources
        self.assertEqual(self.contract.ROUTE_SOURCES_PATH, URL)
        schema = self.operation['requestBody']['content']['multipart/form-data']['schema']
        self.assertEqual(list(schema['properties']), list(ci.FIELDS) + [ci.UPLOAD])
        self.assertEqual(schema['required'], list(ci.REQUIRED) + [ci.UPLOAD])
        self.assertFalse(schema['additionalProperties'])
        self.assertEqual(schema['properties']['kind']['enum'], list(sources.KINDS))
        self.assertEqual(set(ci.KIND_ACCEPTS), set(sources.KINDS))
        self.assertIn(str(sources.SOURCE_MAX_BYTES // (1024 * 1024)), schema['properties']['file']['description'])

    def test_every_status_is_documented_and_the_result_is_counts_only(self):
        from services import dast_route_source_ci as ci
        self.assertEqual(set(self.operation['responses']),
                         {'200', '201', '400', '401', '403', '413', '422', '429', '500'})
        result = self.doc['components']['schemas']['RouteSourceResult']
        self.assertEqual(list(result['properties']), list(ci.RESULT_KEYS))
        self.assertEqual(result['required'], list(ci.RESULT_KEYS))
        self.assertFalse(result['additionalProperties'])
        self.assertEqual({k: v['type'] for k, v in result['properties'].items()},
                         {'stored': 'boolean', 'kind': 'string', 'entries': 'integer', 'warnings': 'integer',
                          'superseded': 'integer'})
        _validator('RouteSourceResult').validate({'stored': True, 'kind': 'k8s', 'entries': 1, 'warnings': 0,
                                                  'superseded': 0})
        self.assertTrue(list(_validator('RouteSourceResult').iter_errors({'stored': True, 'kind': 'k8s', 'entries': 1,
                                                                          'warnings': 0, 'superseded': 0,
                                                                          'suggestions': []})))
        for code in ('200', '201'):
            ref = self.operation['responses'][code]['content']['application/json']['schema']['$ref']
            self.assertTrue(ref.endswith('/RouteSourceResult'))

    def test_the_document_is_valid_openapi_3_1(self):
        from openapi_spec_validator import validate
        validate(self.doc)

    def test_the_api_document_has_the_section(self):
        from services import dast_route_source_ci as ci
        section = _doc_section('## DAST routing sources')
        self.assertIn(f'`POST {URL}`', section)
        rows = [line for line in section.splitlines() if line.startswith('| `')]
        documented = {re.findall(r'`([^`]+)`', row)[0] for row in rows}
        self.assertTrue(set(ci.FIELDS) | {ci.UPLOAD} <= documented, documented)
        self.assertTrue(set(self.operation['responses']) <= documented, documented)
        self.assertIn('`kind=k8s`', section)
        tr = (DOC.parent / 'import-api-v3.tr.md').read_text()
        self.assertIn('{#dast-routing-sources}', tr)


# -- the CI recipe -----------------------------------------------------------------------------------------------------

_FAKE_KUBECTL = r'''#!{python}
import json, os, sys
args = sys.argv[1:]
with open(os.environ['FAKE_KUBECTL_LOG'], 'a') as f:
    f.write(json.dumps(args) + '\n')
fail = os.environ.get('FAKE_KUBECTL_FAIL', '')
if fail == 'all' or (fail == 'httproute' and any('httproute' in a for a in args)):
    sys.stderr.write('error: the server doesn\'t have a resource type "httproute"\n')
    sys.exit(1)
if args[:1] == ['get']:
    sys.stdout.write(os.environ.get('FAKE_ROUTES', '{{"kind": "List", "items": []}}'))
'''


def _sandbox(test):
    box = Sandbox()
    test.addCleanup(box.cleanup)
    path = os.path.join(box.bin, 'kubectl')
    with open(path, 'w') as f:
        f.write(_FAKE_KUBECTL.format(python=sys.executable))
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    box.kubectl_log = os.path.join(box.root, 'kubectl.jsonl')
    return box


def _kubectl_calls(box):
    if not os.path.exists(box.kubectl_log):
        return []
    with open(box.kubectl_log) as f:
        return [json.loads(line) for line in f if line.strip()]


def generate(target, mode='full', product_name='northwind', **kw):
    from services import ci_generator as gen
    return gen.generate_routing(product_name=product_name, target=target, mode=mode, dashboard_url=BASE_URL,
                                site_name=SITE, overrides=kw.pop('overrides', {}), **kw)


class CigenRoutingRecipeTest(unittest.TestCase):
    """No database: the generator's output, run under dash with a fake kubectl and a fake curl."""

    def test_the_recipe(self):
        from services import ci_recipes
        recipe = ci_recipes.ROUTING_RECIPE
        self.assertEqual(recipe.name, 'Kubernetes routing manifests')
        self.assertEqual(recipe.command, 'kubectl get ingress,httproute -A -o json')
        self.assertRegex(recipe.image, r'^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$')
        self.assertEqual(recipe.kind, 'k8s')
        self.assertNotIn(recipe.name, ci_recipes.RECIPES, 'not a scanner: no catalog row, no import recipe')
        self.assertIn(recipe.name, ci_recipes.recipe_names(), 'an air-gapped installation can mirror its image')
        self.assertEqual(ci_recipes.parse_overrides(json.dumps({recipe.name: 'registry.example/k8s:1'})),
                         {recipe.name: 'registry.example/k8s:1'})

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_the_shell_script_reads_the_cluster_and_sends_the_file_with_kind_k8s(self):
        from services import ci_generator as gen
        box = _sandbox(self)
        routes = k8s_list(INGRESS).decode()
        generated = generate(gen.SHELL, product_name="O'Brien $(touch pwned) shop")
        self.assertEqual(generated.filename, 'secops-kubernetes-routing-manifests-full.sh')
        result = box.run(generated.text, env={'SECOPS_API_TOKEN': 'tok-123', 'FAKE_ROUTES': routes,
                                              'FAKE_KUBECTL_LOG': box.kubectl_log})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(_kubectl_calls(box), [['get', 'ingress,httproute', '-A', '-o', 'json']])
        (call,) = box.curl_calls()
        self.assertEqual(form_strings(call['argv']), ["product_name=O'Brien $(touch pwned) shop", 'kind=k8s'])
        self.assertIn('file=@k8s-routes.json', call['argv'])
        self.assertEqual(call['argv'][-1], f'{BASE_URL}{URL}')
        self.assertEqual(call['file'], routes)
        self.assertEqual(call['stdin'], 'Authorization: Token tok-123\n')
        self.assertNotIn('tok-123', ' '.join(call['argv']))
        self.assertFalse(os.path.exists(os.path.join(box.work, 'pwned')), 'a field value ran as a command')

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_a_cluster_without_the_gateway_api_sends_its_ingresses_and_a_failing_kubectl_sends_nothing(self):
        from services import ci_generator as gen
        box = _sandbox(self)
        text = generate(gen.SHELL).text
        env = {'SECOPS_API_TOKEN': 't', 'FAKE_KUBECTL_LOG': box.kubectl_log, 'FAKE_ROUTES': k8s_list(INGRESS).decode()}
        result = box.run(text, env={**env, 'FAKE_KUBECTL_FAIL': 'httproute', 'SECOPS_K8S_NAMESPACE': 'shop'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(_kubectl_calls(box), [['get', 'ingress,httproute', '-n', 'shop', '-o', 'json'],
                                               ['get', 'ingress', '-n', 'shop', '-o', 'json']])
        self.assertIn('Ingresses only', result.stderr)
        self.assertEqual(len(box.curl_calls()), 1)
        failing = _sandbox(self)
        result = failing.run(text, env={**env, 'FAKE_KUBECTL_LOG': failing.kubectl_log, 'FAKE_KUBECTL_FAIL': 'all'})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(failing.curl_calls(), [], 'nothing is sent when kubectl cannot read the cluster')

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_upload_mode_and_curl_send_an_existing_file(self):
        from services import ci_generator as gen
        box = _sandbox(self)
        with open(os.path.join(box.work, 'routes.json'), 'w') as f:
            f.write('{}')
        result = box.run(generate(gen.SHELL, mode='upload', report='routes.json').text,
                         env={'SECOPS_API_TOKEN': 't', 'FAKE_KUBECTL_LOG': box.kubectl_log})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(_kubectl_calls(box), [])
        self.assertIn('file=@routes.json', box.curl_calls()[0]['argv'])
        curl = generate(gen.CURL, mode='upload').text
        self.assertIn("--form-string 'kind=k8s'", curl)
        self.assertIn("-F 'file=@k8s-routes.json'", curl)
        self.assertIn(URL, curl)
        missing = box.run(generate(gen.SHELL, mode='upload', report='absent.json').text,
                          env={'SECOPS_API_TOKEN': 't', 'FAKE_KUBECTL_LOG': box.kubectl_log})
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(len(box.curl_calls()), 1)

    def test_gitlab_two_jobs_valid_against_the_schema(self):
        import jsonschema
        from services import ci_generator as gen
        from services import ci_recipes
        validator = jsonschema.Draft7Validator(json.loads((CIGEN / 'schemas' / 'gitlab-ci.json').read_text()))
        for mode in ('full', 'upload'):
            with self.subTest(mode=mode):
                generated = generate(gen.GITLAB, mode=mode, overrides={ci_recipes.ROUTING_RECIPE.name: 'mirror/k8s:1'})
                self.assertEqual(generated.filename, 'secops-kubernetes-routing-manifests.gitlab-ci.yml')
                jobs = yaml.safe_load(generated.text)
                self.assertEqual([e.message for e in validator.iter_errors(jobs)], [])
                upload = jobs['secops-k8s-routes-upload']
                self.assertEqual(upload['image']['name'], ci_recipes.upload_image({}))
                self.assertIn('$SECOPS_API_TOKEN', '\n'.join(upload['script']))
                if mode == 'full':
                    read = jobs['secops-k8s-routes-read']
                    self.assertEqual(read['image']['name'], 'mirror/k8s:1')
                    self.assertEqual(read['artifacts']['paths'], ['k8s-routes.json'])
                    self.assertNotIn('SECOPS_API_TOKEN', '\n'.join(read['script']))
                    self.assertEqual(upload['needs'], [{'job': 'secops-k8s-routes-read', 'artifacts': True}])
                else:
                    self.assertEqual(set(jobs), {'secops-k8s-routes-upload'})
                if DASH:
                    for name, job in jobs.items():
                        check = subprocess.run([DASH, '-n'], input='\n'.join(job['script']) + '\n',
                                               capture_output=True, text=True)
                        self.assertEqual(check.returncode, 0, (name, check.stderr))

    def test_github_one_job_valid_against_the_schema(self):
        import jsonschema
        from services import ci_generator as gen
        from tests.test_cigen_02_github import SCHEMA, workflow
        validator = jsonschema.Draft7Validator(json.loads(SCHEMA.read_text()))
        generated = generate(gen.GITHUB, product_name='shop ${{ secrets.X }}')
        self.assertEqual(generated.filename, 'secops-kubernetes-routing-manifests.yml')
        doc = workflow(generated.text)
        self.assertEqual([e.message for e in validator.iter_errors(doc)], [])
        (job,) = doc['jobs'].values()
        names = [step.get('name') for step in job['steps']]
        self.assertEqual(names, ['Read the routing manifests', 'Upload'])
        upload = job['steps'][1]
        self.assertEqual(upload['env']['SECOPS_API_TOKEN'], '${{ secrets.SECOPS_API_TOKEN }}')
        self.assertNotIn('${{ secrets.X', generated.text, 'a value never becomes an Actions expression')
        self.assertIn("$''{{ secrets.X }}", generated.text)
        if DASH:
            for step in job['steps']:
                check = subprocess.run([DASH, '-n'], input=step['run'], capture_output=True, text=True)
                self.assertEqual(check.returncode, 0, check.stderr)

    def test_unsupported_targets_and_unsafe_values_are_refused(self):
        from services import ci_generator as gen
        for target in (gen.AZURE, gen.JENKINS, 'nope'):
            with self.subTest(target=target), self.assertRaises(gen.GeneratorError):
                generate(target)
        with self.assertRaises(gen.GeneratorError):
            generate(gen.CURL, mode='full')
        for bad in ('', 'a\nb', 'x' * 256):
            with self.subTest(product_name=bad), self.assertRaises(gen.GeneratorError):
                generate(gen.SHELL, product_name=bad)
        with self.assertRaises(gen.GeneratorError):
            generate(gen.SHELL, report='-x.json')

    def test_the_api_documents_gitlab_example_is_the_generators_output(self):
        from services import ci_generator as gen
        section = DOC.read_text().split('### Routing manifests from GitLab CI', 1)[1]
        example = re.search(r'```yaml\n(.*?)```', section, re.S).group(1)
        text = gen.generate_routing(product_name='northwind', target=gen.GITLAB, mode='full',
                                    dashboard_url=BASE_URL, site_name='x', overrides={}).text
        self.assertEqual(example, '\n'.join(text.split('\n')[1:]))


if __name__ == '__main__':
    unittest.main()
