"""DAST-20-E: API scans of a ZAP definition from an OpenAPI document (`zap-api-scan.py -f openapi`).

Plan: internal plan DAST-20, section 4 and part E of section 9.

- **The mode.** A ZAP definition with `api_source` (`url` or `repository`) runs `zap-api-scan.py` instead of the
  baseline: ZAP imports the document and requests every operation in it once, with generated values, then runs its
  passive rules and, in active mode, its active API rules (policy `API-Minimal`). Passive mode passes `-S`, which in
  ZAP 2.16.1 only skips the active scan: the import still sends every operation of the document, whatever its method
  (verified in the image's `zap-api-scan.py`, 2026-10-25). So a scan that does not allow operations beyond GET, HEAD
  and OPTIONS (neither `api_writes` nor active mode, with the active confirmation for its host and the host row's
  `active_allowed`) gets a copy of the document with every such operation removed, made by run-scanner in the pod after
  its checks (`runner.zap_api_strip_writes`; the application counts with the same method rule, `READ_METHODS`), and
  the run logs one line with the counts. A document with no read operation scans nothing, so it is refused with
  `NOTHING_TO_SCAN`: at enqueue for a repository document (its operations are counted there), by run-scanner (exit 79,
  ZAP not started) for an address document. Save passes either way. With the permission the document stays whole.
  Exit 79 is not retried (`no_retry_errors`: the same document is refused again).
- **Where the document comes from.** `url`: an address on the target's own scheme, host and port (refused otherwise,
  `scan_definition_service._zap_complete`), fetched by run-scanner inside the job (no redirect followed, at most
  `DOCUMENT_MAX_BYTES`) and checked there with the same rules as here; with a scan login it carries the scan token
  (to the target's origin only). `repository`: a path and a branch or tag of the
  Project's repository, read at enqueue by the application through the SCM connection (`read_from_repository`, DAST-04's
  `repository_reader`), checked here, stored on the job (`manual_scan_job.dast_api_document`, migration 268) and handed
  to the pod as the attempt's ConfigMap `secops-dast-spec-<job>-<attempt>`, mounted read-only into `scanner-zap` only.
- **The checks** (`check_document`, mirrored by `runner.zap_api_document_check`): UTF-8 JSON or YAML (no alias, no
  custom tag: DAST-04's loader), one document, OpenAPI 3.x or Swagger 2.0, at most `DOCUMENT_MAX_BYTES`, no `$ref` to
  another file (ZAP would fetch it from wherever it points), every absolute server address (root, path and operation
  `servers`; Swagger's `host` and `schemes`) on the target's scheme, host and port (`SERVERS_REFUSED` otherwise; a
  relative one is read against the target). `-O <target origin>` is passed to ZAP as well,
  so every request it builds goes to the target whatever the document says.
- **Routing.** After a completed run the document the runner scanned (artifact-only report kind `zap_api_spec`) is
  stored as a DAST-04 routing source with `origin='scan'` (`store_scanned_document`), so the Rules tab's suggestions see
  its server paths; the same content again is "already loaded" (no row, no audit).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from utils.errors import N_

logger = logging.getLogger(__name__)

#: The definition's document sources. Absent (or `none`) is a web scan (part B).
SOURCE_NONE = 'none'
SOURCE_URL = 'url'
SOURCE_REPOSITORY = 'repository'
SOURCES = (SOURCE_NONE, SOURCE_URL, SOURCE_REPOSITORY)
#: The largest document a scan takes, in bytes. A ConfigMap holds at most 1 MiB with its metadata, and the uploader
#: sends the document back as an artifact; a constant, not a setting (the no-idle-settings rule).
DOCUMENT_MAX_BYTES = 768 * 1024
#: The OpenAPI operation keys of a path item, and those that only read (RFC 9110's safe methods).
OPERATION_METHODS = ('get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace')
READ_METHODS = frozenset({'get', 'head', 'options'})
#: How many nodes the `$ref` walk visits before it gives up (a document that big is not one we scan).
MAX_NODES = 400_000
#: The ConfigMap's key (the file name in the mount) per format; run-scanner and ZAP read the extension.
CONFIG_MAP_KEYS = {'json': 'openapi.json', 'yaml': 'openapi.yaml'}
#: A repository path: relative, no `..` or `.` segment, letters, digits and `._-/` only, a JSON or YAML file.
REPOSITORY_PATH = re.compile(r'^(?!/)(?!.*(?:^|/)\.{1,2}(?:/|$))[A-Za-z0-9._/-]{1,512}\.(?:json|ya?ml)$')
#: The routing source's label prefix (one current row per definition and document).
ROUTING_LABEL_PREFIX = 'scan:'

NOT_OPENAPI = N_('The API document is not an OpenAPI 3 or Swagger 2.0 document.')
TOO_LARGE = N_('The API document is larger than %(kib)s KiB.')
ONE_DOCUMENT = N_('The API file holds more than one YAML document; an OpenAPI file holds one.')
EXTERNAL_REF = N_('The API document refers to another file ($ref); only references inside the document are read, so '
                  'ZAP never fetches a file from another address.')
TOO_BIG_TREE = N_('The API document has too many entries to scan.')
SERVERS_REFUSED = N_("The API document's servers are not the target: every server address in it must use the "
                     "target's scheme, host and port, or be a path.")
NO_OPERATIONS = N_('The API document has no operation to scan.')
#: DAST-20-E-F2: the document address answered 401, 403 or a redirect. The same request fails the same way (and with a
#: login a second attempt costs a second grant), so unlike a timeout or a 5xx it is not retried.
ADDRESS_REFUSED = N_('The API document address answered with a refusal (401 or 403) or a redirect instead of the '
                     'document. A redirect is not followed, and the scan token is sent only when the definition has '
                     'a login.')
#: The runner's exit code for a refused document, and the one refusal a retry may cure (the address did not answer: a
#: timeout, a connection error or a 5xx is a passing fault; the same text as `runner.ZAP_API_SENTENCES['not_fetched']`).
REFUSED_EXIT_CODE = 79
NOT_FETCHED_TEXT = 'The API document address did not answer with the document'
NO_RETRY_SENTENCE = N_('This scan was not retried: the same document would be refused again. Correct the document or '
                       'the definition, then run the scan again.')
NOTHING_TO_SCAN = N_('Every operation in the API document changes data, and a scan that does not allow that sends only '
                     'read operations (GET, HEAD, OPTIONS), so there is nothing to scan. Allow operations that change '
                     'data in the definition (with the confirmation, and the host row allowing active scans), or use a '
                     'document with read operations.')


#: The document refusals run-scanner prints word for word (`runner.ZAP_API_SENTENCES`, parity in
#: tests/test_dast_20e_runner.py), with their parameters. The runner's last output keeps only its last 300 characters
#: (`runner.ERROR_TAIL_CHARS`, `scan_diagnostics_service.SCANNER_OUTPUT_CHARS`), so the longest (NOTHING_TO_SCAN, 320)
#: arrived cut at the front ("he API document changes data, ..."; DAST-20-E-F1, mscan run 2b).
RUNNER_REFUSALS = ((NOT_OPENAPI, {}), (TOO_LARGE, {'kib': DOCUMENT_MAX_BYTES // 1024}), (ONE_DOCUMENT, {}),
                   (EXTERNAL_REF, {}), (TOO_BIG_TREE, {}), (SERVERS_REFUSED, {}), (NO_OPERATIONS, {}),
                   (NOTHING_TO_SCAN, {}), (ADDRESS_REFUSED, {}))


def runner_refusal(output):
    """The fixed sentence run-scanner refused an API document with, whole and translatable (a `LocalizedError`), read
    from the runner's last output (the sentence, or its last 300 characters, at least 40 of them); None for any other
    output, so the scan page shows that output as it came."""
    from utils.errors import LocalizedError
    text = ' '.join(str(output or '').split())
    if not text:
        return None
    for msgid, params in RUNNER_REFUSALS:
        english = ' '.join((msgid % params if params else str(msgid)).split())
        if text == english or (len(text) >= 40 and english.endswith(text)):
            return LocalizedError(msgid, **params)
    return None


class DastApiSpecError(ValueError):
    """A document a scan refuses; `msgid` and `params` are its fixed sentence (marked, translated where shown)."""

    def __init__(self, msgid, **params):
        self.msgid = msgid
        self.params = params
        super().__init__(msgid % params if params else msgid)


@dataclass
class DocumentFacts:
    """What `check_document` read: `format` (`json` or `yaml`), `version` (`2.0` or the `openapi` value), `title`, the
    number of paths and operations, the operations beyond GET, HEAD and OPTIONS (`write_operations`, with their
    upper-case methods in `write_methods`) and the read ones (`read_operations`)."""
    format: str
    version: str
    title: str
    paths: int
    operations: int
    write_methods: tuple = field(default_factory=tuple)
    write_operations: int = 0

    @property
    def read_operations(self) -> int:
        return self.operations - self.write_operations


def api_source(options) -> str:
    """The definition's (or snapshot's) document source: `url`, `repository`, or `none` for a web scan."""
    options = options or {}
    value = options.get('api_source') or options.get('zap_api_source') or SOURCE_NONE
    return value if value in SOURCES else SOURCE_NONE


def is_api_scan(options) -> bool:
    return api_source(options) != SOURCE_NONE


def writes_requested(options) -> bool:
    """Whether a definition (or snapshot) lets ZAP send operations beyond GET: active mode, or an API scan with
    `api_writes`. Both need the active confirmation and the host row's `active_allowed`."""
    options = options or {}
    mode = options.get('mode') or options.get('zap_mode') or 'passive'
    if mode == 'active':
        return True
    return is_api_scan(options) and bool(options.get('api_writes') or options.get('zap_api_writes'))


def host_mode(options) -> str:
    """The mode the host list is asked with: `active` whenever the scan may change data (`writes_requested`)."""
    return 'active' if writes_requested(options) else 'passive'


def origin_of(url) -> str:
    """`scheme://host[:port]` of an address (default port left out, host lower-case), '' when it has none."""
    try:
        parts = urlsplit(str(url or '').strip())
        port = parts.port
    except ValueError:
        return ''
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return ''
    default = 443 if parts.scheme == 'https' else 80
    return f'{parts.scheme}://{parts.hostname.lower()}' + (f':{port}' if port and port != default else '')


def _load(data: bytes):
    """The one document of the file and its format, or `DastApiSpecError`. DAST-04's decoder and alias-free loader."""
    from services import dast_route_sources as sources
    if len(data or b'') > DOCUMENT_MAX_BYTES:
        raise DastApiSpecError(TOO_LARGE, kib=DOCUMENT_MAX_BYTES // 1024)
    try:
        text = sources._decode(data or b'')
        documents = sources._load_documents(text)
    except sources.DastRouteSourceError as exc:
        # DAST-04's sentence (not UTF-8, empty, not valid JSON or YAML, an alias, nested too deep).
        raise DastApiSpecError(str(exc)) from None
    documents = [document for document in documents if document is not None]
    if len(documents) != 1:
        raise DastApiSpecError(ONE_DOCUMENT if documents else NOT_OPENAPI)
    fmt = 'json' if text.lstrip()[:1] in ('{', '[') else 'yaml'
    return documents[0], fmt


def _walk_refs(document):
    """Refuse a `$ref` that is not `#...` anywhere in the document (iterative; at most MAX_NODES nodes)."""
    stack, seen = [document], 0
    while stack:
        node = stack.pop()
        seen += 1
        if seen > MAX_NODES:
            raise DastApiSpecError(TOO_BIG_TREE)
        if isinstance(node, dict):
            for key, value in node.items():
                if key == '$ref' and not (isinstance(value, str) and value.startswith('#')):
                    raise DastApiSpecError(EXTERNAL_REF)
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(value for value in node if isinstance(value, (dict, list)))


def _server_url(server) -> str:
    """A server object's address with the defaults of its variables put in (OpenAPI 3)."""
    url = server.get('url') if isinstance(server, dict) else server
    url = str(url or '').strip()
    variables = server.get('variables') if isinstance(server, dict) and isinstance(server.get('variables'), dict) else {}

    def replace(match):
        variable = variables.get(match.group(1))
        default = variable.get('default') if isinstance(variable, dict) else None
        return str(default) if default not in (None, '') else match.group(0)
    return re.sub(r'\{([^{}]*)\}', replace, url)


def _server_fits(url, target_origin) -> bool:
    """A relative address (a path) always fits: it is read against the target. An absolute or scheme-relative one fits
    only on the target's scheme, host and port; a variable left in its scheme or host does not fit."""
    text = url or '/'
    if text.startswith('//'):
        text = target_origin.split('://', 1)[0] + ':' + text
    if '://' not in text:
        return True
    authority = text.split('://', 1)[1].split('/', 1)[0]
    if '{' in text.split('://', 1)[0] or '{' in authority:
        return False
    return origin_of(text) == target_origin


def _servers(document) -> list:
    """Every server address an OpenAPI 3 document names: the root's, each path item's and each operation's."""
    found = []

    def take(holder):
        servers = holder.get('servers') if isinstance(holder, dict) else None
        if isinstance(servers, list):
            found.extend(_server_url(server) for server in servers)
        elif servers is not None:
            found.append(None)              # not a list: not a document we read
    take(document)
    for item in (document.get('paths') or {}).values():
        if isinstance(item, dict):
            take(item)
            for method in OPERATION_METHODS:
                take(item.get(method))
    return found


def check_document(data: bytes, target_url) -> DocumentFacts:
    """Read one OpenAPI document (bytes) for a scan of `target_url`; `DastApiSpecError` with its fixed sentence when the
    scan cannot take it (module docstring). Pure: no session, no network. The methods rule is not here
    (it strips operations, in the runner, depending on the definition)."""
    target_origin = origin_of(target_url)
    document, fmt = _load(data)
    if not isinstance(document, dict):
        raise DastApiSpecError(NOT_OPENAPI)
    swagger, openapi = document.get('swagger'), document.get('openapi')
    if str(swagger) == '2.0' and openapi is None:
        version = '2.0'
    elif openapi is not None and swagger is None and re.match(r'^3\.\d+(\.\d+)?$', str(openapi)):
        version = str(openapi)
    else:
        raise DastApiSpecError(NOT_OPENAPI)
    paths = document.get('paths')
    if not isinstance(paths, dict):
        raise DastApiSpecError(NOT_OPENAPI)
    _walk_refs(document)
    if version == '2.0':
        host = document.get('host')
        schemes = document.get('schemes')
        if host is not None:
            if not isinstance(host, str) or not target_origin:
                raise DastApiSpecError(SERVERS_REFUSED)
            scheme = target_origin.split('://', 1)[0]
            if origin_of(f'{scheme}://{host.strip()}/') != target_origin:
                raise DastApiSpecError(SERVERS_REFUSED)
        if schemes is not None:
            if not isinstance(schemes, list) or target_origin.split('://', 1)[0] not in [str(s).lower() for s in schemes]:
                raise DastApiSpecError(SERVERS_REFUSED)
    else:
        for url in _servers(document):
            if url is None or not _server_fits(url, target_origin):
                raise DastApiSpecError(SERVERS_REFUSED)
    operations, write_operations, writes = 0, 0, set()
    for item in paths.values():
        if not isinstance(item, dict):
            continue
        for method in OPERATION_METHODS:
            if isinstance(item.get(method), dict):
                operations += 1
                if method not in READ_METHODS:
                    write_operations += 1
                    writes.add(method.upper())
    if not operations:
        raise DastApiSpecError(NO_OPERATIONS)
    info = document.get('info') if isinstance(document.get('info'), dict) else {}
    title = re.sub(r'[\x00-\x1f\x7f]', ' ', str(info.get('title') or 'OpenAPI')).strip()[:120] or 'OpenAPI'
    return DocumentFacts(format=fmt, version=version, title=title, paths=len(paths), operations=operations,
                         write_methods=tuple(sorted(writes)), write_operations=write_operations)


# -- the repository read (at enqueue) ---------------------------------------------------------------------------------

@dataclass
class RepositoryDocument:
    """A document read from the Project's repository: its bytes, where they came from and what `check_document` saw."""
    data: bytes
    facts: DocumentFacts
    repository: str
    host: str
    provider: str
    path: str
    ref: str
    sha: str


def read_from_repository(project, path, ref, target_url, *, reader=None) -> RepositoryDocument:
    """Read `path` at `ref` from `project`'s repository through its SCM connection (DAST-04 part 4: the repository of the
    first Environment with an address, `dast_route_sources.resolve_project_repository`, read by the connection's own
    client; a provider that reads no files is refused before any request), resolve `ref` to one commit first, then
    `check_document`. `DastApiSpecError` with a sentence when nothing usable was read. Sends requests to the SCM host
    only; never stores anything."""
    from services import dast_route_sources as sources
    from services import manual_scan_service as ms
    if not REPOSITORY_PATH.match(str(path or '')):
        raise DastApiSpecError(N_('The API document path must be a relative path to a .json, .yaml or .yml file in the '
                                  'repository.'))
    try:
        ref = ms.validate_ref(ref)
    except ms.ManualScanError as exc:
        raise DastApiSpecError(exc.msgid, **getattr(exc, 'params', {})) from None
    try:
        target, connection = sources.resolve_project_repository(project)
    except sources.DastRouteSourceError as exc:
        raise DastApiSpecError(exc.msgid, **getattr(exc, 'params', {})) from None
    reader = reader or sources.repository_reader(connection)
    repository = target['project_path']
    sha = reader.resolve_ref(repository, ref)
    try:
        sha = ms.validate_commit_sha(sha) if sha else None
    except ms.ManualScanError:
        sha = None
    if not sha:
        raise DastApiSpecError(N_('Could not resolve %(ref)s in %(repository)s; check that the branch or tag exists and '
                                  'that the connection can read the repository.'), ref=ref, repository=repository)
    content = reader.get_file(repository, path, sha)
    if content is None:
        raise DastApiSpecError(N_('%(path)s was not found in %(repository)s at %(ref)s, or the connection cannot read '
                                  'it.'), path=path, repository=repository, ref=ref)
    data = content if isinstance(content, bytes) else str(content).encode('utf-8')
    if sources.TEMPLATE_MARKER.encode() in data:
        raise DastApiSpecError(N_('The API document is a template ({{ … }}); a scan reads a finished document.'))
    facts = check_document(data, target_url)
    return RepositoryDocument(data=data, facts=facts, repository=repository, host=target['host'],
                              provider=connection.provider, path=path, ref=ref, sha=sha)


def run_plan(project, options, target_url, *, writes_allowed, reader=None):
    """What a run of an API definition freezes: `(snapshot keys, document text or None)`. For `repository` the document
    is read and checked now (`read_from_repository`; a document with no read operation is refused with `NOTHING_TO_SCAN`
    unless `writes_allowed`, no other method is refused); for
    `url` only the address is frozen, the runner reads and checks it in the pod. `DastApiSpecError` when the run
    cannot start. None for a web scan."""
    source = api_source(options)
    if source == SOURCE_NONE:
        return None, None
    frozen = {'zap_api_source': source, 'dast_api_writes_allowed': bool(writes_allowed)}
    if source == SOURCE_URL:
        url = options.get('api_spec_url')
        if not url or origin_of(url) != origin_of(target_url):
            raise DastApiSpecError(N_('The API document address must be on the scheme, host and port of the web '
                                      'address to scan.'))
        frozen['zap_api_spec_url'] = url
        return frozen, None
    document = read_from_repository(project, options.get('api_spec_path'), options.get('api_spec_ref'), target_url,
                                    reader=reader)
    if not writes_allowed and document.facts.read_operations == 0:
        # Every operation changes data and this scan sends reads only: the pod would scan nothing (and run-scanner would
        # refuse it), so the enqueue says so now.
        raise DastApiSpecError(NOTHING_TO_SCAN)
    import hashlib
    frozen.update({
        'zap_api_spec_path': document.path, 'zap_api_spec_ref': document.ref, 'zap_api_spec_sha': document.sha,
        'zap_api_spec_repository': f'{document.host}/{document.repository}', 'zap_api_spec_provider': document.provider,
        'zap_api_spec_format': document.facts.format, 'zap_api_spec_bytes': len(document.data),
        'zap_api_spec_sha256': hashlib.sha256(document.data).hexdigest(),
        'zap_api_spec_operations': document.facts.operations,
        # What a scan that does not allow writes sends: the read operations.
        'zap_api_spec_read_operations': document.facts.read_operations,
    })
    return frozen, document.data.decode('utf-8-sig')


def describe(snapshot) -> dict | None:
    """The scan page's and the run page's line about the document of a snapshot or a definition's options:
    `{'source', 'url', 'path', 'ref', 'sha', 'repository', 'writes'}`; None for a web scan. `writes` is whether
    operations beyond GET were allowed (the whole document is sent); without it only the read operations are."""
    snapshot = snapshot or {}
    source = api_source(snapshot)
    if source == SOURCE_NONE:
        return None
    writes = bool(snapshot.get('dast_api_writes_allowed') if 'dast_api_writes_allowed' in snapshot
                  else writes_requested(snapshot))
    return {'source': source,
            'url': snapshot.get('zap_api_spec_url') or snapshot.get('api_spec_url'),
            'path': snapshot.get('zap_api_spec_path') or snapshot.get('api_spec_path'),
            'ref': snapshot.get('zap_api_spec_ref') or snapshot.get('api_spec_ref'),
            'sha': (snapshot.get('zap_api_spec_sha') or '')[:12] or None,
            'repository': snapshot.get('zap_api_spec_repository'),
            'writes': writes}


def no_retry_errors(job):
    """What a DAST job's dead letter says when run-scanner refused its API document (exit 79): the sentences the task
    stored (what the code means and the runner's last output, e.g. `NOTHING_TO_SCAN`), then `NO_RETRY_SENTENCE`. The
    same document is refused the same way, so there is no retry (`manual_scan_service.dead_letter_refused_login`, one
    path with the refused login). None when the job is not that case: another kind, another exit code, or the address
    that did not answer (`NOT_FETCHED_TEXT`: a passing fault that keeps its budgeted retry). A 401, 403 or redirect on
    the document address (`ADDRESS_REFUSED`) is not that case: it is not retried."""
    from utils.errors import LocalizedError
    if getattr(job, 'kind', None) != 'dast':
        return None
    for task in getattr(job, 'tasks', None) or []:
        if getattr(task, 'scanner', None) != 'ZAP' or getattr(task, 'exit_code', None) != REFUSED_EXIT_CODE:
            continue
        if NOT_FETCHED_TEXT in (task.error or ''):
            return None
        stored = task.error_i18n if isinstance(task.error_i18n, list) else [task.error_i18n]
        errors = [LocalizedError(item['msgid'], **(item.get('params') or {})) for item in stored
                  if isinstance(item, dict) and isinstance(item.get('msgid'), str)]
        if not errors:
            from services.scan_diagnostics_service import ZAP_EXIT_CODES
            errors = [LocalizedError(ZAP_EXIT_CODES[REFUSED_EXIT_CODE])]
        return errors + [LocalizedError(NO_RETRY_SENTENCE)]
    return None


# -- routing (after the scan) -----------------------------------------------------------------------------------------

def routing_label(job) -> str:
    """The routing source's label: one current row per definition and document place."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    name = str(snapshot.get('definition_name') or snapshot.get('dast_stream_title') or f'job {job.id}')
    place = snapshot.get('zap_api_spec_url') or (
        f"{snapshot.get('zap_api_spec_repository') or ''}:{snapshot.get('zap_api_spec_path') or ''}")
    return f'{ROUTING_LABEL_PREFIX}{name} {place}'[:255]


def store_scanned_document(session, job, task, attempt, exit_code):
    """After the import of a completed API scan (ZAP exit 0, 1 or 2): the document the runner scanned (the artifact-only
    `zap_api_spec` of this attempt) becomes a routing source of the job's Product with `origin='scan'` and the job's
    Project. Best effort and in its own savepoint: a document DAST-04's parser refuses, or a failed write, is logged and
    changes nothing else. Returns the `StoreResult` or None."""
    from services import dast_route_sources as sources
    from services import manual_scan_service as ms
    from utils.audit import system_actor
    if not is_api_scan(getattr(job, 'config_snapshot', None)):
        return None
    try:
        if int(exit_code) not in (0, 1, 2):
            return None
    except (TypeError, ValueError):
        return None
    stored = ms.report_for_delivery(session, task, int(attempt), 'zap_api_spec')
    if stored is None or not stored.artifact_data:
        return None
    data = stored.artifact_data.encode('utf-8')
    try:
        parsed = sources.parse_source(data, 'openapi')
    except sources.DastRouteSourceError:
        logger.info('Manual scan job %s: the scanned API document gave no routing rows.', job.id)
        return None
    from models.native import NativeProject
    project = session.get(NativeProject, job.project_id) if job.project_id else None
    if project is None or not project.prod_type_id or parsed.kind != 'openapi':
        return None
    try:
        with session.begin_nested():
            result = sources.store_source(session, project.prod_type_id, parsed, label=routing_label(job),
                                          fingerprint=sources.fingerprint(data),
                                          actor=system_actor('Manual scan callback'), origin='scan',
                                          project_id=project.id)
        session.commit()
        return result
    except Exception:                                   # noqa: BLE001 -- routing evidence, never the import's outcome
        session.rollback()
        logger.warning('Manual scan job %s: the scanned API document was not stored as a routing source.', job.id,
                       exc_info=True)
        return None
