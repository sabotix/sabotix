"""DAST-04 part 2: the sources of routing suggestions a person loads (S2), and what the parser reads from them.

- `parse_source` is pure: Kubernetes Ingress (`networking.k8s.io/v1`; a `List`, a multi-document YAML, JSON),
  Gateway API HTTPRoute (`v1`, `v1beta1`), OpenAPI 3.x and Swagger 2.0; every other document is skipped unread.
- No secret leaves the parser: a `Secret` kind, `metadata.annotations`, `tls[].secretName`, security schemes and
  examples carry canaries that must appear nowhere: not in the stored row, the audit, the page or the log.
- Limits are code constants: size, documents, entries, depth, YAML aliases; a broken file writes nothing.
- The latest source per (Product, kind, label) is current; the one before keeps `superseded_at` (K11 a). The same
  content loaded twice creates no row ("already loaded"). Remove closes a source; its suggestions drop.
- Loading a source writes no rule.
"""
import io
import json
import logging
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.test_dast_04_suggestions import SuggestionSetup

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'dast_route_sources'
CANARY = 'CANARY'


def fixture(name) -> bytes:
    return (FIXTURES / name).read_bytes()


def parse(name):
    from services.dast_route_sources import parse_source
    return parse_source(fixture(name), name)


def _rows(parsed):
    return [(e['host'], e['path'], e['path_type'], e['backend']) for e in parsed.entries]


def _codes(parsed):
    return sorted((w['code'], w.get('value')) for w in parsed.warnings)


class ParseIngressTest(unittest.TestCase):
    """Pure functions, no database."""

    def test_the_kubectl_list_gives_nine_rows_and_skips_the_wildcard_the_hostless_rule_and_the_other_kinds(self):
        parsed = parse('ingress-list.yaml')
        self.assertEqual(parsed.kind, 'ingress')
        self.assertEqual(_rows(parsed), [
            ('app.example.com', '/api/users', 'Prefix', 'users-service'),
            ('app.example.com', '/api/billing', 'Prefix', 'shop-billing'),
            ('app.example.com', '/home', 'Prefix', 'cdn-proxy'),
            ('app.example.com', '/legacy', 'ImplementationSpecific', 'shop-gateway'),
            ('console.example.com', '', 'Prefix', 'console-svc'),
            ('console.example.com', '/login', 'Exact', 'console-svc'),
            ('pay.example.com', '', 'Prefix', 'shop-billing'),
            ('other.example.com', '', 'Prefix', 'wiki'),
            ('static.example.com', '/assets', 'Prefix', 'shop-gateway'),
        ])
        first = parsed.entries[0]
        self.assertEqual((first['kind'], first['namespace'], first['resource'], first['doc'], first['ref'], first['port']),
                         ('ingress', 'shop', 'shop-public', 1, 'rules[0].http.paths[0]', '8080'))
        self.assertEqual(parsed.entries[2]['port'], 'http')
        legacy = parsed.entries[3]
        self.assertEqual((legacy['cut_from'], legacy['ref']), ('/legacy/(.*)', 'rules[0].http.paths[3]'))
        self.assertEqual(parsed.entries[4]['ref'], 'rules[1].http.paths[0]')
        self.assertEqual(parsed.entries[6]['doc'], 2)
        self.assertEqual(_codes(parsed), [('host_missing', None), ('wildcard_host', '*.example.com')])
        self.assertEqual(parsed.skipped_kinds, {'Secret': 1, 'ConfigMap': 1})

    def test_a_multi_document_yaml_counts_every_document_and_names_an_unknown_api_version(self):
        parsed = parse('ingress-multidoc.yaml')
        self.assertEqual(parsed.kind, 'ingress')
        self.assertEqual(_rows(parsed), [('admin.example.com', '/metrics', 'Prefix', 'metrics-svc'),
                                         ('tlsonly.example.com', '', 'tls', '')])
        self.assertEqual([e['doc'] for e in parsed.entries], [1, 4])
        self.assertEqual(parsed.entries[1]['ref'], 'tls[0].hosts[0]')
        self.assertEqual(parsed.skipped_kinds, {'Ingress (extensions/v1beta1)': 1})
        self.assertEqual(parsed.warnings, [])

    def test_regex_paths_are_cut_at_the_first_metacharacter_on_a_segment_boundary(self):
        """K10 (a): `/api/(.*)` -> `/api`; a pattern inside a segment drops that segment; nothing left is the host."""
        from services.dast_route_sources import cut_regex
        self.assertEqual(cut_regex('/legacy/(v[0-9]+)/.*'), ('/legacy', True))
        self.assertEqual(cut_regex('/api/(.*)'), ('/api', True))
        self.assertEqual(cut_regex('/api/v1.*'), ('/api', True))
        self.assertEqual(cut_regex('/legacy/.*'), ('/legacy', True))
        self.assertEqual(cut_regex('/(.*)'), ('/', True))
        self.assertEqual(cut_regex('^/api/users$'), ('/api/users', True))   # anchors go, nothing is lost
        self.assertEqual(cut_regex('/api/v1.0/users'), ('/api/v1.0/users', False))   # a dot alone is a path character
        self.assertEqual(cut_regex('/plain'), ('/plain', False))


class ParseHttpRouteTest(unittest.TestCase):

    def test_gateway_v1_routes(self):
        parsed = parse('httproute-v1.yaml')
        self.assertEqual(parsed.kind, 'httproute')
        self.assertEqual(_rows(parsed), [
            ('app.example.com', '/api/users', 'PathPrefix', 'shop-users'),
            ('app.example.com', '/legacy', 'RegularExpression', 'shop-gateway'),
            ('static.example.com', '/assets', 'PathPrefix', 'shop-billing'),
            ('console.example.com', '', 'PathPrefix', 'console-svc'),
        ])
        legacy = parsed.entries[1]
        self.assertEqual((legacy['cut_from'], legacy['others'], legacy['ref'], legacy['resource'], legacy['doc']),
                         ('/legacy/(v[0-9]+)/.*', ['shop-gateway-canary'], 'rules[1].matches[0]', 'api-routes', 1))
        self.assertEqual(parsed.entries[3]['ref'], 'rules[0].matches[0]')
        self.assertEqual(parsed.entries[3]['doc'], 3)
        self.assertEqual(_codes(parsed), [('no_hostnames', 'no-hostnames'), ('wildcard_host', '*.example.com')])
        self.assertEqual(parsed.skipped_kinds, {'Gateway': 1})

    def test_gateway_v1beta1_in_a_json_list(self):
        parsed = parse('httproute-v1beta1.json')
        self.assertEqual(parsed.kind, 'httproute')
        self.assertEqual(_rows(parsed), [('console.example.com', '', 'PathPrefix', 'shop-console')])
        self.assertEqual(parsed.warnings, [])

    def test_ingress_and_httproute_in_one_list_is_one_kubernetes_source(self):
        """`kubectl get ingress,httproute -A -o yaml` is one List of both kinds."""
        from services.dast_route_sources import parse_source
        ingress = fixture('ingress-list.yaml').decode()
        route = fixture('httproute-v1beta1.json')
        item = json.loads(route)['items'][0]
        combined = ingress + '- ' + json.dumps(item) + '\n'
        parsed = parse_source(combined.encode(), 'both.yaml')
        self.assertEqual(parsed.kind, 'k8s')
        self.assertEqual(len(parsed.entries), 10)
        self.assertEqual({e['kind'] for e in parsed.entries}, {'ingress', 'httproute'})


class ParseOpenApiTest(unittest.TestCase):

    def test_openapi_3_0_with_a_server_variable_and_a_common_path_prefix(self):
        parsed = parse('openapi-3.0.yaml')
        self.assertEqual(parsed.kind, 'openapi')
        (entry,) = parsed.entries
        self.assertEqual((entry['host'], entry['path'], entry['path_type'], entry['backend']),
                         ('pay.example.com', '/v1', 'server', 'Billing API'))
        self.assertEqual((entry['version'], entry['server_url'], entry['ref'], entry['path_count'],
                          entry['common_prefix'], entry['resource'], entry.get('relative', False)),
                         ('3.0.3', 'https://pay.example.com', 'servers[0].url', 3, '/v1', 'Billing API', False))
        self.assertEqual(_codes(parsed), [('local_server', 'http://localhost:8080')])

    def test_openapi_3_1_relative_server_and_an_unresolved_variable(self):
        parsed = parse('openapi-3.1.json')
        (entry,) = parsed.entries
        self.assertEqual((entry['host'], entry['path'], entry['relative'], entry['backend'], entry['path_count'],
                          entry.get('common_prefix', ''), entry['version']),
                         ('', '/api/users', True, 'Users API', 3, '', '3.1.0'))
        self.assertEqual(_codes(parsed), [('unresolved_server', 'https://{region}.example.com/api/users')])

    def test_swagger_2_0_host_and_base_path(self):
        parsed = parse('swagger-2.0.json')
        (entry,) = parsed.entries
        self.assertEqual((entry['host'], entry['path'], entry['backend'], entry['version'], entry['server_url'],
                          entry['path_count']),
                         ('console.example.com', '/api', 'Console API', '2.0', 'https://console.example.com/api', 2))

    def test_a_swagger_without_a_host_is_a_relative_server(self):
        from services.dast_route_sources import parse_source
        parsed = parse_source(json.dumps({'swagger': '2.0', 'info': {'title': 'X'}, 'basePath': '/x',
                                          'paths': {'/a': {}}}).encode(), 'swagger.json')
        (entry,) = parsed.entries
        self.assertEqual((entry['host'], entry['path'], entry['relative']), ('', '/x', True))

    def test_an_openapi_without_servers_is_the_root_relative_server(self):
        from services.dast_route_sources import parse_source
        parsed = parse_source(json.dumps({'openapi': '3.0.0', 'info': {'title': 'X'},
                                          'paths': {'/v2/a': {}, '/v2/b': {}}}).encode(), 'o.json')
        (entry,) = parsed.entries
        self.assertEqual((entry['host'], entry['path'], entry['relative'], entry['common_prefix']),
                         ('', '/v2', True, '/v2'))


class NoSecretLeavesTheParserTest(unittest.TestCase):

    def test_no_canary_in_any_parsed_output(self):
        for name in sorted(p.name for p in FIXTURES.iterdir()):
            parsed = parse(name)
            dumped = json.dumps({'kind': parsed.kind, 'entries': parsed.entries, 'warnings': parsed.warnings,
                                 'skipped': parsed.skipped_kinds})
            self.assertNotIn(CANARY, dumped, name)
            self.assertIn(CANARY, fixture(name).decode(), name)   # every fixture carries one, so the check means something


class LimitsAndBrokenInputTest(unittest.TestCase):

    def _refused(self, data, filename='x.yaml'):
        from services.dast_route_sources import DastRouteSourceError, parse_source
        from utils.errors import AdminInputError
        with self.assertRaises(DastRouteSourceError) as caught:
            parse_source(data, filename)
        self.assertIsInstance(caught.exception, AdminInputError)
        return caught.exception.user_message()

    def test_the_limits_are_constants(self):
        from services import dast_route_sources as sources
        self.assertEqual(sources.SOURCE_MAX_BYTES, 2 * 1024 * 1024)
        self.assertEqual(sources.MAX_DOCUMENTS, 500)
        self.assertEqual(sources.MAX_ENTRIES, 2000)
        self.assertEqual(sources.MAX_PATHS, 5000)
        self.assertGreater(sources.MAX_DEPTH, 8)

    def test_oversized_too_many_documents_entries_paths_and_depth(self):
        from services import dast_route_sources as sources
        self.assertIn('MiB', self._refused(b'a' * (sources.SOURCE_MAX_BYTES + 1)))
        many = ''.join('---\nkind: ConfigMap\n' for _ in range(sources.MAX_DOCUMENTS + 1))
        self.assertIn(str(sources.MAX_DOCUMENTS), self._refused(many.encode()))
        items = [{'apiVersion': 'v1', 'kind': 'ConfigMap'} for _ in range(sources.MAX_DOCUMENTS + 1)]
        self.assertIn(str(sources.MAX_DOCUMENTS),
                      self._refused(json.dumps({'kind': 'List', 'items': items}).encode(), 'list.json'))
        paths = [{'path': f'/p{i}', 'pathType': 'Prefix', 'backend': {'service': {'name': 's', 'port': {'number': 80}}}}
                 for i in range(sources.MAX_ENTRIES + 1)]
        ingress = {'apiVersion': 'networking.k8s.io/v1', 'kind': 'Ingress', 'metadata': {'name': 'i'},
                   'spec': {'rules': [{'host': 'a.example.com', 'http': {'paths': paths}}]}}
        self.assertIn(str(sources.MAX_ENTRIES), self._refused(json.dumps(ingress).encode(), 'i.json'))
        spec = {'openapi': '3.0.0', 'info': {'title': 'X'}, 'servers': [{'url': 'https://a.example.com'}],
                'paths': {f'/p/{i}': {} for i in range(sources.MAX_PATHS + 1)}}
        self.assertIn(str(sources.MAX_PATHS), self._refused(json.dumps(spec).encode(), 'o.json'))
        deep = '[' * (sources.MAX_DEPTH + 5) + ']' * (sources.MAX_DEPTH + 5)
        self.assertIn('deep', self._refused(deep.encode(), 'deep.json'))

    def test_broken_yaml_json_a_custom_tag_aliases_and_bad_encoding(self):
        from services import dast_route_sources as sources
        self.assertIn('YAML', self._refused(b'kind: Ingress\nspec: [\n'))
        self.assertIn('JSON', self._refused(b'{"kind": ', 'x.json'))
        self.assertIn('YAML', self._refused(b'!!python/object/apply:os.system ["echo"]\n'))
        self.assertIn('YAML', self._refused(b'kind: !Ref Ingress\n'))
        bomb = 'a: &a [x, x]\n' + ''.join(f'{chr(98 + i)}: &{chr(98 + i)} [*{chr(97 + i)}, *{chr(97 + i)}]\n'
                                          for i in range(sources.MAX_ALIASES))
        self.assertIn('alias', self._refused(bomb.encode()))
        self.assertIn('UTF-8', self._refused(b'\xff\xfe\x00kind'))
        self.assertIn('empty', self._refused(b'   \n'))

    def test_a_file_without_a_recognised_document_or_mixing_the_two_families_is_refused(self):
        message = self._refused(b'apiVersion: v1\nkind: Secret\ndata:\n  k: CANARY-ONLY-SECRET\n')
        self.assertIn('Secret', message)
        self.assertNotIn('CANARY', message)
        mixed = fixture('openapi-3.0.yaml').decode() + '\n---\n' + fixture('ingress-multidoc.yaml').decode()
        self.assertIn('both', self._refused(mixed.encode()))

    def test_a_list_document_is_fine_in_json_and_the_file_name_does_not_decide(self):
        """`.json` holding YAML, `.yaml` holding JSON: the content decides."""
        from services.dast_route_sources import parse_source
        parsed = parse_source(fixture('httproute-v1beta1.json'), 'anything.yaml')
        self.assertEqual(len(parsed.entries), 1)
        parsed = parse_source(fixture('openapi-3.0.yaml'), 'anything.json')
        self.assertEqual(len(parsed.entries), 1)


class SourceStorageSetup(SuggestionSetup):

    def _base(self):
        return f'/product/{self.shop.id}/dast-routing'

    def _upload(self, name, data=None, filename=None):
        return self.client.post(f'{self._base()}/sources',
                                data={'file': (io.BytesIO(data if data is not None else fixture(name)),
                                               filename or name)},
                                content_type='multipart/form-data')

    def _sources(self):
        from models.native import NativeDastRouteSource
        self.db.session.expire_all()
        return self.db.session.query(NativeDastRouteSource).order_by(NativeDastRouteSource.id).all()

    def _store(self, name, actor=None):
        from services import dast_route_sources as sources
        data = fixture(name)
        result = sources.store_source(self.db.session, self.shop.id, sources.parse_source(data, name), label=name,
                                      fingerprint=sources.fingerprint(data), actor=actor or self.users['admin'])
        self.db.session.commit()
        return result

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _category, message in sess.get('_flashes', [])]


class StoreSourceTest(SourceStorageSetup, unittest.TestCase):

    def test_store_supersedes_the_previous_load_of_the_same_kind_and_label(self):
        first = self._store('ingress-list.yaml')
        self.assertFalse(first.already_loaded)
        self.assertEqual((first.row.kind, first.row.origin, first.row.label, first.row.entry_count,
                          first.row.created_by, first.row.superseded_at, first.row.project_id),
                         ('ingress', 'upload', 'ingress-list.yaml', 9, 'admin', None, None))
        self.assertEqual(len(first.row.fingerprint), 64)
        self.assertTrue(any(w['code'] == 'skipped_kinds' for w in first.row.warnings))
        # the same content again: no row, "already loaded"
        again = self._store('ingress-list.yaml')
        self.assertTrue(again.already_loaded)
        self.assertEqual(again.row.id, first.row.id)
        self.assertEqual(len(self._sources()), 1)
        # other content under the same label: a new current row, the old one closed with the date
        from services import dast_route_sources as sources
        data = fixture('ingress-list.yaml') + b'\n# second revision\n'
        second = sources.store_source(self.db.session, self.shop.id, sources.parse_source(data, 'ingress-list.yaml'),
                                      label='ingress-list.yaml', fingerprint=sources.fingerprint(data),
                                      actor=self.users['pmaint'])
        self.db.session.commit()
        self.assertEqual(second.superseded, [first.row.id])
        rows = {row.id: row for row in self._sources()}
        self.assertIsNotNone(rows[first.row.id].superseded_at)
        self.assertIsNone(rows[second.row.id].superseded_at)
        self.assertEqual([s['status'] for s in sources.list_sources(self.db.session, self.shop.id)],
                         ['current', 'superseded'])
        # a different label of the same kind is its own line
        self._store('ingress-multidoc.yaml')
        self.assertEqual(len([r for r in self._sources() if r.superseded_at is None]), 2)
        audit = self._audit('dast_route_source_load')
        self.assertEqual(len(audit), 3)
        self.assertIn('ingress-list.yaml', audit[1].detail)
        self.assertIn(f'#{first.row.id}', audit[1].detail)

    def test_remove_closes_the_source_and_its_suggestions_drop(self):
        from services import dast_route_sources as sources
        from services.dast_route_service import DastRouteError
        result = self._store('ingress-list.yaml')
        unseen = {g['host'] for g in self._suggestions()['unseen']}
        self.assertIn('pay.example.com', unseen)
        sources.remove_source(self.db.session, self.shop.id, result.row.id, actor=self.users['powner'])
        self.db.session.commit()
        (row,) = self._sources()
        self.assertIsNotNone(row.superseded_at)
        self.assertEqual(self._suggestions()['unseen'], [])
        self.assertEqual([s['status'] for s in sources.list_sources(self.db.session, self.shop.id)], ['removed'])
        (audit,) = self._audit('dast_route_source_remove')
        self.assertEqual((audit.user_email, audit.target_id), ('powner@example.com', str(row.id)))
        # a second remove changes nothing; another Product's source is not ours
        sources.remove_source(self.db.session, self.shop.id, result.row.id, actor=self.users['powner'])
        self.assertEqual(len(self._audit('dast_route_source_remove')), 1)
        from models.native import NativeProduct
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.commit()
        with self.assertRaises(DastRouteError):
            sources.remove_source(self.db.session, other.id, result.row.id, actor=self.users['admin'])

    def test_a_source_of_another_product_is_not_read_here(self):
        from models.native import NativeProduct
        from services import dast_route_sources as sources
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.commit()
        data = fixture('ingress-list.yaml')
        sources.store_source(self.db.session, other.id, sources.parse_source(data, 'i.yaml'), label='i.yaml',
                             fingerprint=sources.fingerprint(data), actor=self.users['admin'])
        self.db.session.commit()
        self.assertEqual(self._suggestions()['unseen'], [])
        self.assertEqual(self._suggestions()['sources'], [])


class SourceRoutesTest(SourceStorageSetup, unittest.TestCase):

    def test_loading_is_for_those_who_may_write_rules(self):
        for uid in ('pdev', 'projmaint', 'billdev', 'outsider'):
            self._login(uid)
            self.assertEqual(self._upload('ingress-list.yaml').status_code, 403, uid)
            self.assertEqual(self.client.post(f'{self._base()}/sources/1/remove').status_code, 403, uid)
        self.assertEqual(self._sources(), [])
        from flask import g
        self.client = self.app.test_client()
        self.assertIn(self._upload('ingress-list.yaml').status_code, (302, 401))
        self.assertEqual(self._sources(), [])

    def test_upload_stores_the_rows_and_the_card_shows_them(self):
        self._login('pmaint')
        response = self._upload('ingress-list.yaml')
        self.assertEqual(response.status_code, 302)
        self.assertIn('tab=suggestions', response.headers['Location'])
        (row,) = self._sources()
        self.assertEqual((row.kind, row.label, row.entry_count, row.created_by, row.origin),
                         ('ingress', 'ingress-list.yaml', 9, 'pmaint', 'upload'))
        self.assertIn('9', self._flashes()[-1])
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertIn('ingress-list.yaml', html)
        self.assertIn(f'{self._base()}/sources/{row.id}/remove', html)
        self.assertIn('type="file"', html)
        self.assertIn('Wildcard host', html)
        self.assertIn('*.example.com', html)
        self.assertIn('Skipped unread', html)
        self.assertIn('Secret', html)
        # the same file again: "already loaded", no row
        self._upload('ingress-list.yaml')
        self.assertEqual(len(self._sources()), 1)
        self.assertIn('already loaded', self._flashes()[-1])
        # another revision under the same name: the previous one is superseded, with its date on the card
        self._upload('ingress-list.yaml', data=fixture('ingress-list.yaml') + b'\n# v2\n')
        rows = self._sources()
        self.assertEqual(len(rows), 2)
        self.assertIsNotNone(rows[0].superseded_at)
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertIn('Superseded', html)
        # remove the current one
        response = self.client.post(f'{self._base()}/sources/{rows[1].id}/remove')
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(self._sources()[1].superseded_at)
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertIn('Removed', html)

    def test_a_refused_file_writes_nothing_and_says_why(self):
        self._login('admin')
        self.assertEqual(self._upload('bad.yaml', data=b'kind: Ingress\nspec: [\n').status_code, 302)
        self.assertEqual(self._sources(), [])
        self.assertIn('YAML', self._flashes()[-1])
        self.assertEqual(self.client.post(f'{self._base()}/sources', data={}).status_code, 302)
        self.assertIn('Choose a file', self._flashes()[-1])
        self.assertEqual(self._sources(), [])
        from services import dast_route_sources as sources
        self._upload('big.yaml', data=b'#' * (sources.SOURCE_MAX_BYTES + 1))
        self.assertEqual(self._sources(), [])
        self.assertIn('MiB', self._flashes()[-1])

    def test_remove_of_another_product_s_source_is_not_found(self):
        from models.native import NativeProduct
        from services import dast_route_sources as sources
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.commit()
        data = fixture('ingress-list.yaml')
        result = sources.store_source(self.db.session, other.id, sources.parse_source(data, 'i.yaml'), label='i.yaml',
                                      fingerprint=sources.fingerprint(data), actor=self.users['admin'])
        self.db.session.commit()
        self._login('admin')
        self.assertEqual(self.client.post(f'{self._base()}/sources/{result.row.id}/remove').status_code, 404)
        self.assertIsNone(self._sources()[0].superseded_at)

    def test_uploads_are_csrf_protected(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.addCleanup(self.app.config.__setitem__, 'WTF_CSRF_ENABLED', False)
        self._login('pmaint')
        self.assertEqual(self._upload('ingress-list.yaml').status_code, 400)
        self.assertEqual(self._sources(), [])

    def test_no_canary_in_the_row_the_audit_the_page_or_the_log(self):
        records = []
        handler = logging.Handler()
        handler.emit = records.append
        logging.getLogger().addHandler(handler)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        self._login('pmaint')
        for name in sorted(p.name for p in FIXTURES.iterdir()):
            self.assertEqual(self._upload(name).status_code, 302, name)
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertNotIn(CANARY, html)
        for row in self._sources():
            self.assertNotIn(CANARY, json.dumps({'label': row.label, 'entries': row.entries, 'warnings': row.warnings,
                                                 'by': row.created_by}))
        from models.dashboard import AuditLog
        for audit in self.db.session.query(AuditLog).all():
            self.assertNotIn(CANARY, f'{audit.action} {audit.target_id} {audit.detail}')
        self.assertNotIn(CANARY, ' '.join(record.getMessage() for record in records))
        self.assertNotIn(CANARY, ' '.join(str(message) for message in self._flashes()))

    def test_loading_a_source_writes_no_rule(self):
        self._login('admin')
        before = self._rule_count()
        for name in ('ingress-list.yaml', 'httproute-v1.yaml', 'openapi-3.0.yaml'):
            self._upload(name)
        self.client.get(f'{self._base()}?tab=suggestions')
        self.assertEqual(len(self._sources()), 3)
        self.assertEqual(self._rule_count(), before)
        self.assertEqual(self._audit('dast_route_save')[-1].detail.count('via suggestion'), 0)


if __name__ == '__main__':
    unittest.main()
