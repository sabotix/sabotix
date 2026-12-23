"""The v3 import API as OpenAPI 3.1, built from the code that enforces it (CIGEN-01).

The field list, the required fields, the severities, the Trivy scope tokens and the built-in scanners are read from
`import_v3_service` and `scanner_catalog_service`, so a field or scanner added there reaches the spec without a
second edit. Only the prose (what a field means, what a status says) is written here, once; a test pins these tables
to `KNOWN_FIELDS` and to `docs/import-api-v3.md`.

v2 is not described here (user decision, 2026-09-29): the spec is the v3 contract only.
"""
from __future__ import annotations

from services import dast_route_source_ci as route_source_ci
from services import scanner_catalog_service as catalog
from services.dast_route_sources import KINDS as ROUTE_SOURCE_KINDS, SOURCE_MAX_BYTES as ROUTE_SOURCE_MAX_BYTES
from services.import_v3_service import OPTIONAL_FIELDS, REQUIRED_FIELDS, SCOPE_TOKENS, SEVERITIES
from services.parsers.sast_common import SOURCE_ROOT_MAX_LENGTH
from services.rate_limiter import SCAN_TRIGGER_LIMIT
from services.scan_content_index_service import MAX_ARTIFACTS, MAX_ENTRIES

OPENAPI_VERSION = '3.1.0'
IMPORT_PATH = '/api/v3/import-scan/'
PREFLIGHT_PATH = '/api/v3/import-scan/preflight/'
#: DAST-04 part 5 (S3): a Product's DAST routing source, sent from CI.
ROUTE_SOURCES_PATH = '/api/v3/dast-route-sources/'
#: CIGEN-05: start a scan on the platform, and read it back.
SCANS_PATH = '/api/v3/scans/'
SCAN_PATH = '/api/v3/scans/{job_id}/'
SCAN_LOGS_PATH = '/api/v3/scans/{job_id}/logs/'
SCAN_READINESS_PATH = '/api/v3/scans/readiness/'
#: SCANCFG-01 phase 5: the saved scan definitions a token may start with `definition`.
SCAN_DEFINITIONS_PATH = '/api/v3/scans/definitions/'

_BOOL = {'type': 'string', 'enum': ['true', 'false']}

#: Every form field: (schema, description). Keys equal `KNOWN_FIELDS` (tested).
FIELDS = {
    'product_name': ({'type': 'string'},
                     'The Product (portfolio), e.g. `northwind`. Must already exist; v3 never creates one (422, with '
                     'similar names).'),
    'project_name': ({'type': 'string'},
                     'The Project, e.g. `northwind-billing-api`. Created under the Product if missing; a Project '
                     'in another Product is a 409.'),
    'environment': ({'type': 'string'},
                    'The Environment, e.g. `Tag Release`. Free text; created if missing. A near-miss of an existing '
                    'name is accepted with a warning.'),
    'scan_type': (None, 'A scanner from the catalog. Case, spaces, `-` and `_` do not matter. `SARIF` reads the '
                        'scanner from the file. Unknown: 422.'),
    'test_title': ({'type': 'string'}, 'Names the scan within the Environment. Part of the stream identity.'),
    'service': ({'type': 'string'}, 'The component. Part of the stream identity.'),
    'close_old_findings': (_BOOL, '`true` closes findings of this stream that the report no longer contains.'),
    'build_id': ({'type': 'string', 'pattern': '^[0-9]+$'},
                 'A positive integer run number. Orders same-day runs; with `commit_hash`, makes a retry '
                 'idempotent.'),
    'commit_hash': ({'type': 'string', 'pattern': '^[0-9a-fA-F]{7,64}$'},
                    '7–64 hex characters. With `build_id`, makes a retried upload return the earlier import.'),
    'branch_tag': ({'type': 'string'}, 'Recorded only. Branches do not separate streams.'),
    'repository_url': ({'type': 'string'},
                       'The repository\'s web address. The Environment has no address: it is stored. The same '
                       'repository: nothing happens. A different repository: the Environment keeps its address and '
                       'the new one is recorded as a proposal for the Project\'s owner to accept or dismiss on the '
                       'project page (a warning says so). Not http(s) (an SSH remote): ignored, with a warning. '
                       'Credentials (`user:password@`), a query string and a fragment are removed before anything is '
                       'stored or recorded, with a warning that never repeats them.'),
    'do_not_reactivate': (_BOOL, '`true` keeps closed findings closed even if the report contains them again.'),
    'minimum_severity': ({'type': 'string', 'enum': list(SEVERITIES)},
                         'Lower findings are not stored but count as seen (they are not closed). Case does not '
                         'matter.'),
    'scan_scope': ({'type': 'string'},
                   f'Trivy only; required with `close_old_findings=true`. The scanners this run enabled, comma '
                   f'separated: {", ".join(SCOPE_TOKENS)} (`rbac`, from `trivy k8s`, closes misconfigurations). '
                   f'Any other scanner: 422 if sent.'),
    'version': ({'type': 'string'}, 'Informational.'),
    'tags': ({'type': 'string'}, 'Informational, comma separated.'),
    'scanner_version': ({'type': 'string', 'maxLength': 50, 'pattern': r'^[0-9A-Za-z][0-9A-Za-z._+~:\-]*$'},
                        'The scanner\'s own version, e.g. `0.74.0` (`$(trivy --version)` gives it). Stored as the '
                        'scan\'s scanner version when the report names none (Trivy\'s JSON does not); a version the '
                        'report carries always wins. Letters, digits and `. _ + - ~ :`, at most 50 characters; '
                        'anything else: 422.'),
    'source_root': ({'type': 'string', 'maxLength': SOURCE_ROOT_MAX_LENGTH},
                    'An absolute directory, e.g. `$CI_PROJECT_DIR`: the checkout the scanner ran in. Removed from the '
                    'start of the report\'s source file paths, on whole path segments, for the scanners that read '
                    'them (Gosec, Bandit, Semgrep JSON, SonarQube, every SARIF scanner, Snyk Code); for another '
                    'scanner it changes nothing and a warning says so. A relative path is kept; an absolute path '
                    'outside the directory is kept and counted in `diagnostics`. Part of the idempotency signature '
                    'when sent. Not absolute, a `.` or `..` segment, a control character or the filesystem root: '
                    '422.'),
}

#: Status → description, per endpoint. The error body is `Error`, except where noted.
IMPORT_RESPONSES = {
    '201': 'Accepted, also when nothing was closed (read `close`).',
    '400': 'Unknown or missing field, or the report (or `visited_urls`, `content_index`) not sent as a file upload '
           '(curl: `-F file=@report.json`).',
    '401': 'No token, or not a valid one.',
    '403': 'The token lacks the `import` scope, or the Project is excluded from scan intake by policy.',
    '409': 'The Project belongs to another Product; move it in the UI, then re-run.',
    '422': 'A malformed value (a `source_root` that is not an absolute directory included), an unknown Product or '
           'scanner, a report (or `visited_urls`, `content_index`) larger than `SCAN_IMPORT_MAX_BYTES`, a '
           '`content_index` that cannot be read as one, or a file that is not a report of that scanner (then the body '
           'is an `ImportResult` with `detail`).',
    '429': 'Too many failed authentications from this address.',
    '500': 'Unexpected error; the body carries a `correlation_id`.',
}
PREFLIGHT_RESPONSES = {
    '200': 'Where an upload with these fields would land and what it would create. Nothing is written.',
    **{code: text for code, text in IMPORT_RESPONSES.items() if code not in ('201',)},
}
PREFLIGHT_RESPONSES['422'] = ('A malformed value (`source_root` included), an unknown Product or scanner, or a '
                              '`content_index` the import would refuse. `scan_type=SARIF` cannot be preflighted: send '
                              'the scanner\'s own name.')



_ROUTE_SOURCE_MIB = ROUTE_SOURCE_MAX_BYTES // (1024 * 1024)

#: DAST-04 part 5: the routing source endpoint's form fields and its upload. Keys equal
#: `dast_route_source_ci.FIELDS` + `UPLOAD` (tested).
ROUTE_SOURCE_FIELDS = {
    'product_name': ({'type': 'string'},
                     'The Product (portfolio) whose DAST routing suggestions the file feeds, e.g. `northwind`. Must '
                     'exist. A token that does not cover the Product (all projects, the Product, or one of its '
                     'Projects) reads 403, whether it exists or not.'),
    'kind': ({'type': 'string', 'enum': list(ROUTE_SOURCE_KINDS)},
             'Optional; read from the file when not sent. Sent, the file must hold it (422 otherwise). `k8s` takes any '
             'Kubernetes routing list (Ingress, HTTPRoute or both) and keeps one source whether or not the list holds '
             'HTTPRoutes; the CI recipe sends it.'),
    'file': ({'type': 'string', 'contentMediaType': 'application/octet-stream'},
             f'The file, as a file upload: `kubectl get ingress,httproute -A -o json` output (JSON or YAML, also '
             f'several documents), or an OpenAPI 3.x or Swagger 2.0 document. At most {_ROUTE_SOURCE_MIB} MiB. Its '
             f'name is the source\'s name: a later file of the same name and kind replaces it. Only names, '
             f'namespaces, hosts, paths and backends are read; any other kind (a Secret, a ConfigMap) is skipped '
             f'unread, and the file itself is not kept.'),
}
ROUTE_SOURCE_RESPONSES = {
    '201': 'Stored: the rows read, the warnings and the earlier sources of the same name and kind it replaces. '
           'Writes no routing rule.',
    '200': 'The same content is already current: nothing was written (`stored` is false). A retried job lands here.',
    '400': 'A missing or unknown field, the file sent as text instead of a file upload, or a file the parser refuses '
           '(not YAML or JSON, a custom YAML tag, over the document, row or path limits, no Ingress, HTTPRoute or '
           'OpenAPI document, or manifests and OpenAPI in one file).',
    '401': 'No token, or not a valid one.',
    '403': 'The token lacks the `import` scope, or does not cover the Product (also when it does not exist).',
    '413': f'The file is larger than {_ROUTE_SOURCE_MIB} MiB.',
    '422': 'An unknown Product (for a token that covers all projects), or a `kind` that is not one of the values or '
           'that the file does not hold.',
    '429': 'Too many failed authentications from this address, or too many uploads.',
    '500': 'Unexpected error; the body carries a `correlation_id`.',
}


def _route_source_request_schema():
    properties = {}
    for name in route_source_ci.FIELDS + (route_source_ci.UPLOAD,):
        schema, description = ROUTE_SOURCE_FIELDS[name]
        properties[name] = {**schema, 'description': description}
    return {'type': 'object', 'properties': properties,
            'required': list(route_source_ci.REQUIRED) + [route_source_ci.UPLOAD], 'additionalProperties': False}


def builtin_scan_types() -> list:
    """Every `scan_type` spelling of the built-in catalog: names, aliases and the generic `SARIF`."""
    names = []
    for name, _parser_key, _category, aliases, _drivers in catalog.DEFAULT_SCANNERS:
        names.append(name)
        names.extend(aliases)
    return names + ['SARIF']


def _scan_type_schema():
    return {'anyOf': [{'type': 'string', 'enum': builtin_scan_types()},
                      {'type': 'string', 'description': 'A scanner an admin added under Settings › Parsers.'}]}


_VISITED_URLS_UPLOAD = {
    'type': 'string', 'contentMediaType': 'text/plain',
    'description': 'Optional. The URLs the scan visited, one a line (ZAP\'s Automation Framework `export` job, '
                   '`type: url`). Read only when DAST routing applies; lets a routed Project close only what was '
                   'visited. A GitLab DAST report carries its own list, which is used instead.'}


_CONTENT_INDEX_UPLOAD = {
    'type': 'string', 'contentMediaType': 'application/octet-stream',
    'description': 'Optional. The file lists of the artifacts the scanned build used, for the advisory content check: '
                   'JSON Lines, plain or gzipped, one artifact version a line: `{"ecosystem": "maven|pypi|npm", '
                   '"package", "version", "sha256" (optional), "entries": [raw archive file names]}`. Read only for '
                   f'the findings this upload reports. At most {MAX_ARTIFACTS} artifact versions and {MAX_ENTRIES} '
                   'entries each; a file that cannot be read as one is a 422. A file in which more than half of the '
                   'artifacts list no code is not used (a warning says so); the report is imported either way. Part '
                   'of the idempotency signature when sent.'}


def _request_schema(with_file):
    properties = {}
    for name in REQUIRED_FIELDS + OPTIONAL_FIELDS:
        schema, description = FIELDS[name]
        schema = _scan_type_schema() if name == 'scan_type' else dict(schema)
        properties[name] = {**schema, 'description': description}
    required = list(REQUIRED_FIELDS)
    if with_file:
        properties['file'] = {'type': 'string', 'contentMediaType': 'application/octet-stream',
                              'description': 'The report, as a file upload.'}
        required.append('file')
        properties['visited_urls'] = _VISITED_URLS_UPLOAD
    else:
        properties['visited_urls'] = _VISITED_URLS_UPLOAD
        properties['file'] = {'type': 'string', 'contentMediaType': 'application/octet-stream',
                              'description': 'Optional. Read only when DAST routing applies, to count where the '
                                             'report\'s findings would go (`routing`).'}
    # ADV-15 (c): the preflight reads it too, and refuses or warns as the import would.
    properties['content_index'] = _CONTENT_INDEX_UPLOAD
    return {'type': 'object', 'properties': properties, 'required': required, 'additionalProperties': False}


_COUNTS = {'type': 'object', 'properties': {k: {'type': 'integer'}
                                            for k in ('total', 'critical', 'high', 'medium', 'low', 'info')}}

_RULES = {'type': 'array', 'description': 'The routing rules that sent findings to this Project.',
          'items': {'type': 'object', 'properties': {'host': {'type': 'string'}, 'path_prefix': {'type': 'string'}},
                    'required': ['host', 'path_prefix'], 'additionalProperties': False}}
_SKIPPED = {'type': 'string',
            'enum': ['no_findings_under_prefix', 'target_excluded', 'token_scope', 'prefix_not_visited',
                     'nothing_to_close'],
            'description': 'Why this Project\'s stream was not imported. New values may be added: treat an unknown '
                           'one as "skipped". `no_findings_under_prefix`: the report has nothing under its rules and '
                           'carries no visit evidence, so nothing in it is closed. `target_excluded`: the Project is '
                           'excluded from scan intake; its findings stay in the uploaded Project. `token_scope`: the '
                           'API token that made the upload could not import into that Project; its findings stay in '
                           'the uploaded Project. A token scoped to projects or portfolios never reads this value: '
                           'it is not told which Projects are outside its scope, only how many '
                           '(`outside_token_scope`). An all-projects token can read it on a replay of a scoped '
                           'token\'s upload. '
                           'With visit evidence: `prefix_not_visited`, the scan visited no URL under its rules; '
                           '`nothing_to_close`, it did, but the Project has no such stream yet.'}
_OUTSIDE_TOKEN_SCOPE = {
    'type': 'integer', 'minimum': 0,
    'description': 'Only for a token scoped to projects or portfolios: how many of the Projects the rules send to '
                   'the token may not import into. They are left out of `targets`: no name, id or rule of theirs '
                   'is returned, so the token learns nothing about a Project it has no grant on. 0 when every '
                   'Project the rules send to is in its scope. Absent for an all-projects token and the shared '
                   'key, which list every target.'}
_TARGET_VISITS = {'type': 'object', 'additionalProperties': False, 'required': ['urls'],
                  'description': 'Only with visit evidence: how many visited URLs speak for this Project.',
                  'properties': {'urls': {'type': 'integer'}}}
_VISIT_EVIDENCE = {
    'type': 'object', 'additionalProperties': False,
    'required': ['source', 'urls', 'targets', 'origin', 'unmatched', 'skipped', 'truncated'],
    'description': 'Only with visit evidence: where it came from and what it covered. `urls` = `targets` + `origin` + '
                   '`unmatched` (distinct URLs); `skipped` counts entries that were not an http(s) URL; `truncated` '
                   'says the list was cut at the limit, and a URL past it was not treated as visited.',
    'properties': {'source': {'type': 'string', 'enum': ['scanned_resources', 'visited_urls']},
                   'urls': {'type': 'integer'}, 'targets': {'type': 'integer'}, 'origin': {'type': 'integer'},
                   'unmatched': {'type': 'integer'}, 'skipped': {'type': 'integer'},
                   'truncated': {'type': 'boolean'}}}
_UNROUTED = {'type': 'object', 'additionalProperties': False, 'required': ['count', 'reasons'],
             'description': 'Findings that stayed in the uploaded Project, by reason.',
             'properties': {'count': {'type': 'integer'}, 'reasons': {
                 'type': 'object', 'additionalProperties': False, 'properties': {
                     'no_matching_rule': {'type': 'integer'}, 'no_url': {'type': 'integer'},
                     'target_excluded': {'type': 'integer'},
                     'token_scope': {'type': 'integer',
                                     'description': 'Findings whose rule sends them to a Project the uploading token '
                                                    'could not import into. A count of findings: it names no '
                                                    'Project.'}}}}}
_ROUTING_OFF = {'type': 'object', 'additionalProperties': False, 'required': ['applied'],
                'description': 'The Product has no enabled routing rule, or the scanner is not a URL-reporting DAST '
                               'scanner: everything is in the uploaded Project, as before.',
                'properties': {'applied': {'const': False}}}

_SCHEMAS = {
    'Error': {
        'type': 'object',
        'properties': {
            'detail': {'type': 'string'},
            'scan_status': {'type': 'string', 'enum': ['rejected']},
            'field': {'type': 'string'},
            'suggestions': {'type': 'array', 'items': {'type': 'string'}},
            'missing_fields': {'type': 'array', 'items': {'type': 'string'}},
            'unknown_fields': {'type': 'array', 'items': {'type': 'string'}},
            'accepted': {'type': 'array', 'items': {'type': 'string'}},
            'current_product': {'type': ['string', 'null']},
            'correlation_id': {'type': 'string'},
        },
        'required': ['detail'],
    },
    'ImportResult': {
        'type': 'object',
        'properties': {
            'import_id': {'type': 'integer'},
            'test_id': {'type': 'integer'},
            'product_id': {'type': 'integer'},
            'project_id': {'type': 'integer'},
            'environment_id': {'type': 'integer'},
            'scanner': {'type': 'string'},
            'stream': {'type': 'object', 'properties': {
                'label': {'type': 'string'}, 'test_title': {'type': 'string'}, 'service': {'type': 'string'},
                'branch_tag': {'type': ['string', 'null']}}},
            'created': {'type': 'object', 'properties': {
                'project': {'type': 'boolean'}, 'environment': {'type': 'boolean'}, 'stream': {'type': 'boolean'},
                'first_stream_in_environment': {'type': 'boolean', 'description':
                    'True when this upload created a stream and the Environment had no other stream before it.'},
                'first_stream_of_scan_type': {'type': 'boolean', 'description':
                    'True when this upload created a stream and the Environment had no stream of the same scanner '
                    'before it (a scanner new to the Environment); also true when first_stream_in_environment is.'}}},
            'scan_status': {'type': 'string', 'description': '`ok`, `incomplete`, `unknown` or `format_invalid`.'},
            'diagnostics': {'type': ['string', 'null']},
            'run_ordering': {'type': 'string', 'enum': ['build_id', 'arrival']},
            'close': {'type': 'object', 'properties': {
                'requested': {'type': 'boolean'}, 'performed': {'type': 'boolean'}, 'closed': {'type': 'integer'},
                'skipped_reason': {'type': ['string', 'null']}}},
            'statistics': {'type': 'object', 'properties': {
                'new': {'type': 'integer'}, 'reactivated': {'type': 'integer'}, 'untouched': {'type': 'integer'},
                'before': _COUNTS, 'after': _COUNTS}},
            'idempotent_replay': {'type': 'boolean'},
            'warnings': {'type': 'array', 'items': {'type': 'string'}},
            'detail': {'type': 'string', 'description': 'Only on 422: why the file is not a report of the scanner.'},
            'routing': {'$ref': '#/components/schemas/ImportRouting'},
        },
    },
    'ImportRouting': {'oneOf': [_ROUTING_OFF, {
        'type': 'object', 'additionalProperties': False, 'required': ['applied', 'targets', 'unrouted'],
        'description': 'DAST routing (the Product\'s host + path prefix rules): the findings under a rule\'s prefix '
                       'were imported into that rule\'s Project, in its Environment of the same name, under this '
                       'upload\'s stream identity. The other fields of the response describe the uploaded '
                       'Project\'s import only. A replay returns the first upload\'s routing. A token scoped to '
                       'projects or portfolios reads only the Projects it may import into in `targets`; the others '
                       'are counted in `outside_token_scope`, on a replay too.',
        'properties': {
            'applied': {'const': True},
            'targets': {'type': 'array', 'items': {'oneOf': [
                {'type': 'object', 'additionalProperties': False,
                 'required': ['project', 'project_id', 'environment', 'environment_id', 'import_id', 'test_id',
                              'rules', 'new', 'reactivated', 'untouched', 'closed', 'close_skipped_reason',
                              'created'],
                 'properties': {
                     'project': {'type': 'string'}, 'project_id': {'type': 'integer'},
                     'environment': {'type': 'string'}, 'environment_id': {'type': 'integer'},
                     'import_id': {'type': 'integer'}, 'test_id': {'type': 'integer'}, 'rules': _RULES,
                     'new': {'type': 'integer'}, 'reactivated': {'type': 'integer'},
                     'untouched': {'type': 'integer'}, 'closed': {'type': 'integer'},
                     'close_skipped_reason': {'type': ['string', 'null']},
                     'created': {'type': 'object', 'additionalProperties': False,
                                 'required': ['environment', 'stream'],
                                 'properties': {'environment': {'type': 'boolean'}, 'stream': {'type': 'boolean'}}},
                     'visit_evidence': _TARGET_VISITS,
                     'kept_open': {'type': 'object', 'additionalProperties': False, 'required': ['url_not_visited'],
                                   'description': 'Only with visit evidence: open findings of this stream the '
                                                  'report no longer lists but that stayed open, because the scan '
                                                  'did not visit their URL (or they have none).',
                                   'properties': {'url_not_visited': {'type': 'integer'}}},
                 }},
                {'type': 'object', 'additionalProperties': False,
                 'required': ['project', 'project_id', 'environment', 'skipped'],
                 'properties': {'project': {'type': ['string', 'null']}, 'project_id': {'type': 'integer'},
                                'environment': {'type': 'string'}, 'skipped': _SKIPPED}},
            ]}},
            'outside_token_scope': _OUTSIDE_TOKEN_SCOPE,
            'unrouted': _UNROUTED,
            'visit_evidence': _VISIT_EVIDENCE,
        }}]},
    'RouteSourceResult': {
        'type': 'object', 'additionalProperties': False, 'required': list(route_source_ci.RESULT_KEYS),
        'description': 'Counts only: the suggestions the source feeds are on the Product\'s DAST routing page, for '
                       'the people who may write rules.',
        'properties': {
            'stored': {'type': 'boolean', 'description': 'false when the same content was already current.'},
            'kind': {'type': 'string', 'enum': list(ROUTE_SOURCE_KINDS),
                     'description': 'The kind the source is stored under: the one sent, else the file\'s.'},
            'entries': {'type': 'integer', 'description': 'The routing rows read from the file.'},
            'warnings': {'type': 'integer',
                         'description': 'What the parser skipped and said why (a wildcard host, a rule without a '
                                        'host; the kinds skipped unread count as one).'},
            'superseded': {'type': 'integer',
                           'description': 'Earlier sources of the same name and kind this one replaces.'},
        }},
    'PreflightResult': {
        'type': 'object',
        'properties': {
            'product_id': {'type': 'integer'},
            'project_id': {'type': ['integer', 'null']},
            'environment_id': {'type': ['integer', 'null']},
            'scanner': {'type': 'string'},
            'closing_capability': {'type': 'string',
                                   'enum': [catalog.CLOSES, catalog.CLOSES_UNLESS_EMPTY, catalog.NEVER_CLOSES]},
            'stream': {'type': 'object', 'properties': {
                'test_title': {'type': 'string'}, 'service': {'type': 'string'},
                'existing': {'type': ['object', 'null'], 'properties': {
                    'last_import_at': {'type': ['string', 'null']}, 'open_findings': {'type': 'integer'}}}}},
            'would_create': {'type': 'object', 'properties': {
                'project': {'type': 'boolean'}, 'environment': {'type': 'boolean'}, 'stream': {'type': 'boolean'},
                'first_stream_in_environment': {'type': 'boolean', 'description':
                    'True when the stream would be created and the Environment has no other stream yet.'},
                'first_stream_of_scan_type': {'type': 'boolean', 'description':
                    'True when the stream would be created and the Environment has no stream of the same scanner '
                    'yet; also true when first_stream_in_environment is.'}}},
            'warnings': {'type': 'array', 'items': {'type': 'string'}},
            'routing': {'$ref': '#/components/schemas/PreflightRouting'},
        },
    },
    'PreflightRouting': {'oneOf': [_ROUTING_OFF, {
        'type': 'object', 'additionalProperties': False, 'required': ['applied', 'counted', 'targets'],
        'description': 'The DAST routing an upload would do. Every Project a rule sends to is listed, except the '
                       'ones a token scoped to projects or portfolios may not import into: those are counted in '
                       '`outside_token_scope`. Attach the report as `file` to count the findings each would get '
                       '(`counted: true`); without it, `findings` and `unrouted` are absent.',
        'properties': {
            'applied': {'const': True},
            'counted': {'type': 'boolean'},
            'targets': {'type': 'array', 'items': {
                'type': 'object', 'additionalProperties': False,
                'required': ['project', 'project_id', 'environment', 'environment_id', 'rules', 'would_create'],
                'properties': {
                    'project': {'type': 'string'}, 'project_id': {'type': 'integer'},
                    'environment': {'type': 'string'}, 'environment_id': {'type': ['integer', 'null']},
                    'rules': _RULES,
                    'would_create': {'type': 'object', 'additionalProperties': False, 'required': ['environment'],
                                     'properties': {'environment': {'type': 'boolean'}}},
                    'findings': {'type': 'integer'},
                    'skipped': _SKIPPED,
                    'visit_evidence': _TARGET_VISITS,
                }}},
            'outside_token_scope': _OUTSIDE_TOKEN_SCOPE,
            'unrouted': _UNROUTED,
            'visit_evidence': _VISIT_EVIDENCE,
        }}]},
}

_SCAN_LIMIT_TEXT = SCAN_TRIGGER_LIMIT.replace(' per ', ' a ')

#: CIGEN-05: the scan endpoints' status tables. Bodies are `Error` (`{"detail": ...}`) except the success.
SCAN_START_RESPONSES = {
    '201': 'The scan is queued. The body is the job; poll `GET /api/v3/scans/{job_id}/` for its progress.',
    '400': 'The body is not a JSON object, a field has the wrong type, `environment_id` is missing or not an integer, '
           '`ref` is missing (not for a DAST definition) or comes with a DAST definition, `definition` is empty or not a '
           'name or an id, `definition` came with `scanner`, `scope` or `semgrep_rulesets`, or a DAST definition came '
           'with `image_ref` or `image_registry_id`.',
    '401': 'No token, or not a valid one.',
    '403': 'The token lacks the `scan` scope, has no Project or Product row to scan with (the shared API key and '
           'all-projects tokens cannot start scans), scans are switched off on this installation, or a DAST scan is '
           'started with a token made by someone who is not a maintainer or owner of the Project (a developer\'s '
           'token never starts one).',
    '404': 'No such Environment, or one the token has no row for (the answer is the same for both); or no such scan '
           'definition in the Environment\'s Project (one that does not exist, one that was deleted and one of '
           'another Project read the same).',
    '409': 'This Environment already has an active scan, or the options do not fit together (for example Semgrep '
           'rulesets with another scanner, a Semgrep Registry pack while Semgrep Registry rules are off, or a mutable '
           'image tag); for a DAST scan also: another DAST scan of the same host is running.',
    '422': 'The Environment has no usable repository address (no address, or no enabled connection for its host), '
           '`ref` is not a valid branch or tag name, a path in `scope` is not allowed, or the scan definition is turned '
           'off (a Project can turn off a Product template for itself), runs only on another Environment of the '
           'Project, or has a scanner with no runner adapter. A DAST scan: the host is not on the Product\'s DAST host '
           'list for this scheme, port and mode, or ZAP is not set up on this installation.',
    '429': f'More than {_SCAN_LIMIT_TEXT} for this token; wait and retry. `Retry-After` says when.',
    '500': 'Unexpected error; the body carries a `correlation_id`.',
    '502': 'The repository host could not resolve `ref`.',
}
SCAN_DEFINITIONS_RESPONSES = {
    '200': 'The definitions the token may start, per Project, in id order, with the paging keys (`total`, `limit`, `offset`, `next`, '
           '`previous`) and the `Link` and `X-Total-Count` headers.',
    '400': '`limit` is not a whole number from 1 to 1000, `offset` is not a whole number of 0 or more, or '
           '`environment_id` is not a whole number.',
    '401': 'No token, or not a valid one.',
    '403': 'The token lacks the `scan` scope, or has no Project or Product row.',
    '404': 'No such Environment, or one the token has no row for. The answer is the same for both.',
    '429': 'Too many failed authentications from this address.',
}
SCAN_STATUS_RESPONSES = {
    '200': 'The job and its tasks.',
    '401': 'No token, or not a valid one.',
    '403': 'The token lacks the `read` scope.',
    '404': 'No such job, or one outside the token\'s Projects. The answer is the same for both.',
    '429': 'Too many failed authentications from this address.',
}
SCAN_READINESS_RESPONSES = {
    '200': 'What would stop a scan, check by check. Nothing is written.',
    '401': 'No token, or not a valid one.',
    '403': 'The token lacks the `scan` scope, or has no Project or Product row.',
    '404': 'No such Environment, or one the token has no row for. The answer is the same for both.',
    '429': 'Too many failed authentications from this address.',
}
SCAN_LOGS_RESPONSES = {
    '200': 'The runner\'s latest output for one container, redacted and bounded to 200 lines or 64 KiB. Not cached.',
    '401': 'No token, or not a valid one.',
    '403': 'The token lacks the `scan_logs` scope, or has no Project or Product row.',
    '404': 'No such job, or one outside the token\'s Projects. The answer is the same for both.',
    '409': '`container` does not belong to this scan.',
    '429': 'Too many failed authentications from this address.',
}

_DATETIME = {'type': ['string', 'null'], 'description': 'An HTTP date in UTC, e.g. `Sat, 10 Oct 2026 12:00:00 GMT`, or null.'}
_SCAN_JOB_PROPERTIES = {
    'id': {'type': 'integer', 'description': 'The job id, for the status and log calls.'},
    'status': {'type': 'string', 'description': 'The job\'s state: `queued`, `dispatching`, `running`, `importing`, '
                                                '`succeeded`, `partial_success`, `failed`, `cancelled`, `timed_out` '
                                                'or `dead_letter`.'},
    'status_label': {'type': 'string'},
    'status_tone': {'type': 'string'},
    'environment_id': {'type': 'integer'},
    'project_id': {'type': ['integer', 'null']},
    'ref': {'type': ['string', 'null'], 'description': 'The branch or tag scanned; null for a DAST scan, which has none.'},
    'commit_sha': {'type': ['string', 'null'], 'description': 'The commit `ref` resolved to when the job was queued; '
                                                              'null for a DAST scan.'},
    'target': {'type': ['string', 'null'], 'description': 'Null except on a DAST scan: the host that is scanned (no '
                                                          'scheme, port or path). The saved address with its path is never repeated in '
                                                'the API.'},
    'short_sha': {'type': 'string'},
    'scope_paths': {'type': 'array', 'items': {'type': 'string'}},
    'attempt': {'type': 'integer'},
    'max_attempts': {'type': 'integer'},
    'scanners': {'type': 'array', 'items': {'type': 'string'}},
    'delivered': {'type': 'array', 'items': {'type': 'string'}, 'description': 'Scanners whose report is imported.'},
    'failed': {'type': 'array', 'items': {'type': 'string'}},
    'pending': {'type': 'array', 'items': {'type': 'string'}},
    'missing_scanners': {'type': 'array', 'items': {'type': 'string'},
                         'description': 'What a `partial_success` lacks.'},
    'report_count': {'type': 'integer'},
    'import_ids': {'type': 'array', 'items': {'type': 'integer'}},
    'requested_by': {'type': ['string', 'null']},
    'trigger_source': {'type': 'string', 'enum': ['API', 'UI', 'Schedule']},
    'queued_at': _DATETIME, 'started_at': _DATETIME, 'finished_at': _DATETIME, 'deadline_at': _DATETIME,
    'cancel_requested_at': _DATETIME,
    'error': {'type': ['string', 'null']},
    'is_active': {'type': 'boolean'},
    'is_terminal': {'type': 'boolean'},
    'scope_snapshot': {'type': 'object'},
    'config_snapshot': {'type': 'object'},
    'stage': {'type': 'string', 'description': 'queued, dispatching, scanning, uploading, importing, complete or '
                                                'failed.'},
    'stage_label': {'type': 'string'},
    'stage_progress': {'type': 'integer', 'minimum': 0, 'maximum': 100},
    'stage_reason': {'type': ['string', 'null']},
    'attempts': {'type': 'array', 'items': {'type': 'integer'}},
}

_SCHEMAS.update({
    'ScanRequest': {
        'type': 'object', 'additionalProperties': True, 'required': ['environment_id', 'ref'],
        'description': 'The JSON body of the start call.',
        'properties': {
            'environment_id': {'type': 'integer', 'description': 'The Environment to scan. It must have a repository '
                                                                  'address on a host with an enabled connection. The '
                                                                  'id is `environment_id` in an import response.'},
            'ref': {'type': 'string', 'description': 'The branch or tag to scan. For a DAST (ZAP) `definition`, which '
                                                     'scans a saved web address, send an empty string or leave it out: a '
                                                     'ref with a value is a 400, never ignored.'},
            'scope': {'type': 'string', 'description': 'Optional. Repository paths to scan, separated by commas or '
                                                       'new lines; the repository root when empty.'},
            'scanner': {'type': 'string', 'description': 'Optional. One scanner (e.g. `Trivy`, `Semgrep`); the '
                                                         'installation\'s default scanners when empty.'},
            'semgrep_rulesets': {'type': 'array', 'items': {'type': 'string'},
                                 'description': 'Optional. Semgrep rule packs to combine; only with `Semgrep`. A Semgrep Registry '
                                                'pack (`p/default`, a URL) is refused with 409 unless an administrator '
                                                'turned on Semgrep Registry rules; absolute paths in the runner image '
                                                'are accepted.'},
            'image_ref': {'type': 'string', 'description': 'Optional. A digest-pinned image '
                                                           '(`<image>@sha256:...`), for `Trivy Image` only.'},
            'image_registry_id': {'type': ['integer', 'string'],
                                  'description': 'Optional, `Trivy Image` only. The private registry login: the id of '
                                                 'an enabled container image registry profile on the image\'s host '
                                                 'that the Environment\'s Project may use, or `"none"` for no login '
                                                 '(409 otherwise; an empty or null value is a 400). Without it the '
                                                 'image\'s host decides: its only usable login, or a 409 naming this '
                                                 'field when the Project may use several. A definition that keeps a '
                                                 'login is its source; another value beside it is a 409.'},
            'definition': {'type': ['string', 'integer'],
                           'description': 'Optional. A saved scan definition of the Environment\'s Project, by name '
                                          '(or id): the Project\'s own definition of that name, turned on or off, else '
                                          'its Product\'s template of that name. It is the one source of the scanner, scope and Semgrep rulesets: '
                                          'sent with `scanner`, `scope` or `semgrep_rulesets` the call is a 400. '
                                          '`image_ref` stays allowed, for a `Trivy Image` definition. '
                                          '`GET /api/v3/scans/definitions/` lists the names.'},
        },
    },
    'ScanJob': {'type': 'object', 'properties': {**_SCAN_JOB_PROPERTIES, 'definition': {
        'type': 'object', 'description': 'Only on a scan started from a definition: the definition and the version '
                                         'this scan froze.',
        'properties': {'id': {'type': 'integer'}, 'name': {'type': 'string'}, 'version': {'type': 'integer'},
                       'source': {'type': 'string', 'enum': ['project', 'product'],
                                  'description': 'Whose definition ran: the Project\'s own (`project`) or its '
                                                 'Product\'s template (`product`).'}}}}},
    'ScanDefinitionList': {
        'type': 'object', 'required': ['count', 'results', 'total', 'limit', 'offset', 'next', 'previous'],
        'properties': {
            'count': {'type': 'integer', 'description': 'Rows in this page.'},
            'results': {'type': 'array', 'items': {'type': 'object', 'properties': {
                'id': {'type': 'integer'},
                'name': {'type': 'string', 'description': 'The value to send as `definition`.'},
                'scanner': {'type': 'string'},
                'project_id': {'type': 'integer'}, 'project': {'type': 'string'},
                'environment_id': {'type': ['integer', 'null'],
                                   'description': 'The one Environment it runs on; null for any Environment of the '
                                                  'Project.'},
                'environment': {'type': ['string', 'null']},
                'version': {'type': 'integer', 'description': 'The current version; a scan freezes the version it '
                                                              'starts with.'},
                'source': {'type': 'string', 'enum': ['project', 'product'],
                           'description': '`project`: a definition of this Project. `product`: a template of its '
                                          'Product that the Project inherits; `project_id` is still the Project the '
                                          'row is listed for, and `environment_id` is null. A Project\'s own '
                                          'definition of the same name replaces the template, and one turned off '
                                          'there removes it from the list.'}}}},
            'total': {'type': 'integer'}, 'limit': {'type': 'integer'}, 'offset': {'type': 'integer'},
            'next': {'type': ['string', 'null']}, 'previous': {'type': ['string', 'null']},
        },
    },
    'ScanJobDetail': {
        'type': 'object',
        'properties': {**_SCAN_JOB_PROPERTIES, 'tasks': {'type': 'array', 'items': {
            'type': 'object', 'properties': {
                'id': {'type': 'integer'}, 'scanner': {'type': 'string'}, 'status': {'type': 'string'},
                'attempt': {'type': 'integer'}, 'exit_code': {'type': ['integer', 'null']},
                'error': {'type': ['string', 'null']},
                'reports': {'type': 'array', 'items': {'type': 'object', 'properties': {
                    'report_kind': {'type': 'string'}, 'status': {'type': 'string'},
                    'import_id': {'type': ['integer', 'null']}, 'attempt': {'type': 'integer'}}}}}}}},
    },
    'ScanReadiness': {
        'type': 'object', 'required': ['ready', 'status', 'warnings', 'checks'],
        'properties': {
            'ready': {'type': 'boolean'},
            'status': {'type': 'string', 'enum': ['ready', 'blocked', 'unknown']},
            'warnings': {'type': 'array', 'items': {'type': 'string'}, 'description': 'Keys of the checks that warn.'},
            'checks': {'type': 'array', 'items': {'type': 'object', 'required': ['key', 'label', 'status', 'detail'],
                                                  'properties': {
                'key': {'type': 'string'}, 'label': {'type': 'string'},
                'status': {'type': 'string', 'enum': ['ready', 'warning', 'blocked', 'unknown']},
                'detail': {'type': 'string'}, 'remediation': {'type': 'string'}}}},
        },
    },
    'ScanLogs': {
        'type': 'object',
        'properties': {
            'job_id': {'type': 'integer'}, 'attempt': {'type': 'integer'},
            'pod': {'type': ['string', 'null']},
            'containers': {'type': 'array', 'items': {'type': 'object', 'properties': {
                'name': {'type': 'string'}, 'state': {'type': 'string'}}}},
            'container': {'type': ['string', 'null']},
            'text': {'type': 'string'}, 'message': {'type': 'string'},
            'active': {'type': 'boolean'}, 'archived': {'type': 'boolean'}, 'truncated': {'type': 'boolean'},
            'tail_lines': {'type': 'integer'}, 'limit_bytes': {'type': 'integer'},
        },
    },
})


def _scan_responses(table, success_schema):
    out = {}
    for code, description in table.items():
        schema = success_schema if code in ('200', '201') else 'Error'
        out[code] = {'description': description,
                     'content': {'application/json': {'schema': {'$ref': f'#/components/schemas/{schema}'}}}}
    return out


_JOB_ID = {'name': 'job_id', 'in': 'path', 'required': True, 'schema': {'type': 'integer'},
           'description': 'The job id from the start call.'}



def _responses(table, success_schema):
    if success_schema == 'RouteSourceResult':
        return {code: {'description': description, 'content': {'application/json': {'schema': {
            '$ref': f"#/components/schemas/{success_schema if code in ('200', '201') else 'Error'}"}}}}
            for code, description in table.items()}
    out = {}
    for code, description in table.items():
        schema = success_schema if code in ('200', '201') else 'Error'
        out[code] = {'description': description,
                     'content': {'application/json': {'schema': {'$ref': f'#/components/schemas/{schema}'}}}}
    out['422']['content']['application/json']['schema'] = (
        {'oneOf': [{'$ref': '#/components/schemas/Error'}, {'$ref': '#/components/schemas/ImportResult'}]}
        if success_schema == 'ImportResult' else {'$ref': '#/components/schemas/Error'})
    return out


def openapi(*, server_url=None, version='') -> dict:
    """The OpenAPI 3.1 document of the v3 import API."""
    security = [{'TokenHeader': []}, {'BearerToken': []}, {'ApiKeyHeader': []}]
    doc = {
        'openapi': OPENAPI_VERSION,
        'info': {
            'title': 'Scan import API',
            'version': version or '3',
            'description': 'Upload scan reports, or ask the platform to scan a repository. Uploads need an API token '
                           'with the `import` scope, scans one with the `scan` scope (`read` to follow a scan, '
                           '`scan_logs` for its output); create it under Integrations › API tokens. Send text '
                           'fields with `curl --form-string`, the report with `-F file=@report`.',
        },
        'paths': {
            IMPORT_PATH: {'post': {
                'operationId': 'importScan',
                'summary': 'Upload one scan report.',
                'security': security,
                'requestBody': {'required': True, 'content': {'multipart/form-data': {
                    'schema': _request_schema(with_file=True)}}},
                'responses': _responses(IMPORT_RESPONSES, 'ImportResult'),
            }},
            PREFLIGHT_PATH: {'post': {
                'operationId': 'preflightImport',
                'summary': 'Where an upload with these fields would land. Writes nothing.',
                'security': security,
                'requestBody': {'required': True, 'content': {'multipart/form-data': {
                    'schema': _request_schema(with_file=False)}}},
                'responses': _responses(PREFLIGHT_RESPONSES, 'PreflightResult'),
            }},
            ROUTE_SOURCES_PATH: {'post': {
                'operationId': 'submitDastRouteSource',
                'summary': 'Send a Kubernetes routing list or an OpenAPI document to a Product\'s DAST routing '
                           'suggestions. Writes no rule.',
                'security': security,
                'requestBody': {'required': True, 'content': {'multipart/form-data': {
                    'schema': _route_source_request_schema()}}},
                'responses': _responses(ROUTE_SOURCE_RESPONSES, 'RouteSourceResult'),
            }},
            SCANS_PATH: {'post': {
                'operationId': 'startScan',
                'summary': 'Ask the platform to scan an Environment\'s repository at a branch or tag.',
                'description': 'Needs the `scan` scope and a Project or Product the token acts on. The scan runs '
                               'on the platform and writes its own stream (`Manual Scan (<scanner>)`); it does '
                               'not continue a stream your CI uploads to and it closes nothing. Scans must be '
                               'switched on for the installation, an Environment has one active scan at a time, '
                               f'and a token may start {_SCAN_LIMIT_TEXT}.',
                'security': security,
                'requestBody': {'required': True, 'content': {'application/json': {
                    'schema': {'$ref': '#/components/schemas/ScanRequest'}}}},
                'responses': _scan_responses(SCAN_START_RESPONSES, 'ScanJob'),
            }},
            SCAN_READINESS_PATH: {'get': {
                'operationId': 'scanReadiness',
                'summary': 'Whether a scan can start, with the reason when it cannot.',
                'description': 'Needs the `scan` scope. With `environment_id`, the Environment\'s repository and '
                               'credential are checked too. Writes nothing.',
                'security': security,
                'parameters': [{'name': 'environment_id', 'in': 'query', 'required': False,
                                'schema': {'type': 'integer'}}],
                'responses': _scan_responses(SCAN_READINESS_RESPONSES, 'ScanReadiness'),
            }},
            SCAN_DEFINITIONS_PATH: {'get': {
                'operationId': 'scanDefinitions',
                'summary': 'The saved scan definitions the token may start with `definition`.',
                'description': 'Needs the `scan` scope. The definitions each Project the token acts on can run, '
                               'live and turned on: its own (`source` `project`) and the templates it inherits from '
                               'its Product (`source` `product`); a template the Project overrides or turned off is '
                               'not listed for it. With `environment_id`, the ones that Environment may run. A row '
                               'names the definition, its scanner, Project, Environment, version and source; options, '
                               'extra arguments and scope are not listed. Paged with `limit` (1 to 1000, default 1000) and `offset`; follow the '
                               '`Link` header\'s `rel="next"`.',
                'security': security,
                'parameters': [{'name': 'environment_id', 'in': 'query', 'required': False,
                                'schema': {'type': 'integer'}},
                               {'name': 'limit', 'in': 'query', 'required': False,
                                'schema': {'type': 'integer', 'minimum': 1, 'maximum': 1000, 'default': 1000}},
                               {'name': 'offset', 'in': 'query', 'required': False,
                                'schema': {'type': 'integer', 'minimum': 0, 'default': 0}}],
                'responses': _scan_responses(SCAN_DEFINITIONS_RESPONSES, 'ScanDefinitionList'),
            }},
            SCAN_PATH: {'get': {
                'operationId': 'scanStatus',
                'summary': 'The state of one scan job and its tasks.',
                'description': 'Needs the `read` scope on the job\'s Project.',
                'security': security,
                'parameters': [_JOB_ID],
                'responses': _scan_responses(SCAN_STATUS_RESPONSES, 'ScanJobDetail'),
            }},
            SCAN_LOGS_PATH: {'get': {
                'operationId': 'scanLogs',
                'summary': 'The runner\'s output for one scan job.',
                'description': 'Needs the separate `scan_logs` scope, which `read` and `scan` do not imply.',
                'security': security,
                'parameters': [_JOB_ID,
                               {'name': 'container', 'in': 'query', 'required': False, 'schema': {'type': 'string'}},
                               {'name': 'attempt', 'in': 'query', 'required': False, 'schema': {'type': 'integer'}}],
                'responses': _scan_responses(SCAN_LOGS_RESPONSES, 'ScanLogs'),
            }},
        },
        'components': {
            'securitySchemes': {
                'TokenHeader': {'type': 'apiKey', 'in': 'header', 'name': 'Authorization',
                                'description': 'The value `Token <token>`.'},
                'BearerToken': {'type': 'http', 'scheme': 'bearer'},
                'ApiKeyHeader': {'type': 'apiKey', 'in': 'header', 'name': 'X-API-Key'},
            },
            'schemas': _SCHEMAS,
        },
    }
    if server_url:
        doc['servers'] = [{'url': server_url.rstrip('/')}]
    return doc
