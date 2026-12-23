"""DAST-04 part 2: the sources a routing suggestion can come from, beside the findings (S2, a loaded file).

`parse_source(data, filename)` is a pure function. It reads three families of documents and nothing else:

- Kubernetes Ingress (`networking.k8s.io/v1`), as one document, a `List` (`kubectl get … -o yaml|json`) or a
  multi-document YAML: `metadata.name`, `metadata.namespace`, `spec.rules` and `spec.tls[].hosts` only;
- Gateway API HTTPRoute (`gateway.networking.k8s.io/v1`, `v1beta1`): `metadata.name`, `metadata.namespace`,
  `spec.hostnames`, `spec.rules[].matches[].path` and `spec.rules[].backendRefs`;
- OpenAPI 3.x and Swagger 2.0: `info.title`, `servers[]` (`url` with `variables[].default`), `host`, `basePath`,
  `schemes` and the keys of `paths`.

Every other document is skipped **unread**: the parser looks at `kind`/`apiVersion` (or `openapi`/`swagger`) and
moves on, so a `Secret` or a `ConfigMap` in a `kubectl` dump, `metadata.annotations` (which may hold
`last-applied-configuration`), `tls[].secretName`, security schemes and examples never reach a row, an audit or a log.
Every stored string is length-limited and free of control characters. The file itself is never kept: the rows
(`entries`) and the warnings are, in `NativeDastRouteSource`.

Paths: `Prefix`/`PathPrefix` as they are, `Exact` as the same prefix with the type kept (a rule takes the subtree; the
tab says so), `ImplementationSpecific` and `RegularExpression` cut at the first regex metacharacter on a segment
boundary (K10 a; nothing left is the host alone). A wildcard host is skipped with a warning (DAST-01 K2). An OpenAPI
server that is relative (`/api/v1`) keeps an empty host (`relative`); the suggestion service attaches it to the hosts
whose findings fall under it.

Limits are code constants, not settings: `SOURCE_MAX_BYTES`, `MAX_DOCUMENTS`, `MAX_ENTRIES`, `MAX_PATHS`,
`PATH_KEY_MAX`, `MAX_DEPTH` and `MAX_ALIASES` (a YAML with many aliases is the billion-laughs shape). A file over a
limit, broken YAML or JSON, a custom tag, a YAML alias or an unknown encoding is refused as `DastRouteSourceError` (an
`AdminInputError`: the message is written for the person, the library's text never shown) and nothing is written.
YAML is read with `SafeLoader` only, through `_NoAliasLoader`, which refuses every alias (SEC-082b M3).

Storage (`store_source`, `remove_source`, `list_sources`): the latest row per (Product, kind, label) is current, the
one before keeps `superseded_at` (K11 a); the same content loaded twice is "already loaded", no row; Remove closes a
row the same way. None of it writes a rule.

Part 4 (S5): `fetch_from_repository` reads the same documents from a Project's repository when a person asks. The
Project's repository and connection are resolved the way manual scans and AI review resolve them
(`manual_scan_service.resolve_scm_target`: the Environment's address, its host's connection, no embedded credential);
the ref is resolved to a SHA first, the tree is listed once, and only the files `select_repository_paths` picks (fixed
names and places, a fixed count) are read, through the connection's own client (GitLab's `GitLabService`, a GitHub
or Azure DevOps `ScmProvider`, every request through the integrations' HTTP layer; a provider that reads no files
here is refused with a sentence, never an empty success). Each file is parsed as a load is and stored with `origin`
= the provider and `project_id` = the Project (a high-confidence vote); the fetch itself is audited. Nothing runs on
a schedule.

Part 5 (S3): CI sends the same files through `POST /api/v3/dast-route-sources/` (`services/dast_route_source_ci.py`):
`limit_request`, `read_upload`, `parse_source` and `store_source` with `origin='ci'`, as a load does.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

import yaml
from flask_babel import gettext

from services import dast_route_service as routing
from utils.errors import AdminInputError, N_

#: The limits (plan "Boyut ve çözümleme sınırları"): code constants, not settings.
SOURCE_MAX_BYTES = 2 * 1024 * 1024
MAX_DOCUMENTS = 500
MAX_ENTRIES = 2000
MAX_PATHS = 5000
MAX_DEPTH = 64
MAX_ALIASES = 20
STRING_MAX = 255
#: The longest OpenAPI path key read (SEC-082b M2); a real one is far shorter, and a longer one is refused.
PATH_KEY_MAX = 2048

#: The kinds a source row carries. `k8s` is a Kubernetes list holding both Ingress and HTTPRoute documents, the shape
#: of `kubectl get ingress,httproute -A -o yaml`; each entry still says which it is (`entry['kind']`).
KINDS = ('ingress', 'httproute', 'k8s', 'openapi')
#: Where a row came from: a load, a CI submission (part 5, `POST /api/v3/dast-route-sources/`), or a repository read
#: through a connection of that provider (part 4: the provider's name, `gitlab`, `github`, `azure_devops` or
#: `bitbucket`, so the card says which host it was read from).
ORIGINS = ('upload', 'ci', 'gitlab', 'github', 'azure_devops', 'bitbucket', 'scan')

_INGRESS_VERSIONS = frozenset({'networking.k8s.io/v1'})
_HTTPROUTE_VERSIONS = frozenset({'gateway.networking.k8s.io/v1', 'gateway.networking.k8s.io/v1beta1'})
_LOCAL_HOSTS = frozenset({'localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]'})
_REGEX_META = re.compile(r'[\\^$|?*+()\[\]{}]')
_VARIABLE = re.compile(r'\{([^{}]*)\}')
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
_ALIAS = re.compile(r'(?<![\w"\'])\*[A-Za-z0-9_-]+')
#: A `{...}` in a segment. No brace inside the braces, so a search is linear: `\{.*\}` backtracked quadratically on
#: a segment of `{a{a{a…` with no `}` (SEC-082b M2). It finds exactly what that one found.
_TEMPLATED_SEGMENT = re.compile(r'\{[^{}]*\}')


class DastRouteSourceError(AdminInputError):
    """A file this parser refuses, with a message for the person who loaded it; never the library's text."""


class DastRouteSourceTooLarge(DastRouteSourceError):
    """A file over `SOURCE_MAX_BYTES`, refused before it is parsed (the v3 API answers 413)."""


@dataclass
class ParsedSource:
    """What one file gave: its `kind`, the extracted rows, the warnings (dicts with a `code`, see `warning_text`)
    and the documents skipped unread, by kind."""
    kind: str
    entries: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    skipped_kinds: dict = field(default_factory=dict)


# -- helpers -----------------------------------------------------------------------------------------------------------

def _clean(value, limit=STRING_MAX) -> str:
    """A stored string: text, control characters out, at most `limit` characters."""
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'true' if value else 'false'
    text = _CONTROL.sub(' ', str(value)).strip()
    return text[:limit]


def _refuse(message) -> DastRouteSourceError:
    return DastRouteSourceError(message)


#: The multipart envelope around a file of `SOURCE_MAX_BYTES`: the declared length may exceed the file by this much.
MULTIPART_SLACK = 64 * 1024


def _too_large() -> DastRouteSourceTooLarge:
    return DastRouteSourceTooLarge(gettext('The file is larger than %(mib)s MiB.',
                                           mib=SOURCE_MAX_BYTES // (1024 * 1024)))


def reject_declared_oversize(content_length):
    """Refuse a request whose declared Content-Length is over the limit, before its body is read (routes/branding.py's
    pattern; a global MAX_CONTENT_LENGTH cannot do it, since scan imports legitimately reach SCAN_IMPORT_MAX_BYTES).
    The page's load and the v3 submission both call it."""
    if content_length is not None and content_length > SOURCE_MAX_BYTES + MULTIPART_SLACK:
        raise _too_large()


def limit_request(request):
    """Bound the request before its body is parsed (SEC-082b I7): the declared length is refused first
    (`reject_declared_oversize`), then the request's own `max_content_length` is set and the body parsed under it, so a
    chunked request with no Content-Length cannot spool more than the limit to a temporary file either.
    `DastRouteSourceTooLarge` over it. The page's load and the v3 submission both call it before `request.files`."""
    from werkzeug.exceptions import RequestEntityTooLarge
    reject_declared_oversize(request.content_length)
    request.max_content_length = SOURCE_MAX_BYTES + MULTIPART_SLACK
    try:
        request.files    # parses form and files now, under the cap
    except RequestEntityTooLarge:
        raise _too_large() from None


def read_upload(upload) -> bytes:
    """The bytes of an uploaded file, read at most one byte past the limit; `DastRouteSourceTooLarge` over it."""
    data = upload.stream.read(SOURCE_MAX_BYTES + 1)
    if len(data) > SOURCE_MAX_BYTES:
        raise _too_large()
    return data


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_label(filename) -> str:
    """The label an upload is stored under: the file's base name, cleaned; `upload` when there is none."""
    text = _clean(str(filename or '').replace('\\', '/').rsplit('/', 1)[-1])
    return text or 'upload'


def cut_regex(path) -> tuple:
    """(prefix, cut): the path up to the first regex metacharacter, on a segment boundary (K10 a).

    `/legacy/(v[0-9]+)/.*` -> `/legacy`; a metacharacter inside a segment drops that segment (`/api/v1.*` -> `/api`);
    the anchors `^` and `$` are not part of a path; nothing left is `/` (the host alone). A dot alone is a path
    character.
    """
    text = str(path or '')
    anchored = text.startswith('^') or text.endswith('$')
    text = text[1:] if text.startswith('^') else text
    text = text[:-1] if text.endswith('$') else text
    match = _REGEX_META.search(text)
    if match is None:
        return text, anchored
    head = text[:match.start()]
    if not head.endswith('/'):
        head = head.rsplit('/', 1)[0] + '/'
    return head.rstrip('/') or '/', True


def _depth(value) -> int:
    """The nesting depth of a parsed document, iteratively."""
    deepest, stack = 0, [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > deepest:
            deepest = depth
        if depth > MAX_DEPTH:
            return depth
        if isinstance(node, dict):
            stack.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend((child, depth + 1) for child in node)
    return deepest


class _Warnings:
    """Warnings keyed by (code, value) with a count, in first-seen order."""

    def __init__(self):
        self._rows = {}

    def add(self, code, value=None, *, doc=None):
        key = (code, _clean(value) if value is not None else None)
        row = self._rows.get(key)
        if row is None:
            row = self._rows[key] = {'code': code, 'count': 0}
            if key[1] is not None:
                row['value'] = key[1]
            if doc is not None:
                row['doc'] = doc
        row['count'] += 1

    def rows(self) -> list:
        return list(self._rows.values())


# -- loading ----------------------------------------------------------------------------------------------------------

def _decode(data: bytes) -> str:
    if len(data) > SOURCE_MAX_BYTES:
        raise _refuse(gettext('The file is larger than %(mib)s MiB.', mib=SOURCE_MAX_BYTES // (1024 * 1024)))
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        raise _refuse(gettext('The file is not UTF-8 text.')) from None
    if '\x00' in text:
        raise _refuse(gettext('The file is not UTF-8 text.'))
    if not text.strip():
        raise _refuse(gettext('The file is empty.'))
    return text


class _AliasRefused(yaml.YAMLError):
    """A YAML alias, refused while composing (SEC-082b M3)."""


class _NoAliasLoader(yaml.SafeLoader):
    """`SafeLoader` that refuses every alias (`*name`, a merge key's `<<: *name` too) before it is resolved. An alias
    shares its node, so a few of them nested give an exponential tree to walk (`_depth`, the extraction) out of a small
    file; real manifests and OpenAPI documents do not use them. An anchor alone is harmless and read."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise _AliasRefused('alias')
        return super().compose_node(parent, index)


def _load_documents(text: str) -> list:
    """The top-level documents of the text: one for JSON, every `---` document for YAML (empty ones included, so a
    `doc N` reference counts as the file does)."""
    if text.lstrip()[:1] in ('{', '['):
        try:
            return [json.loads(text)]
        except (ValueError, RecursionError):
            raise _refuse(gettext('The file is not valid JSON.')) from None
    if len(_ALIAS.findall(text)) > MAX_ALIASES:
        raise _refuse(gettext('The file uses more than %(max)s YAML aliases; a plain manifest or document has none.',
                              max=MAX_ALIASES))
    documents = []
    try:
        # `yaml.safe_load_all`'s loader, with aliases refused (`_NoAliasLoader`).
        for document in yaml.load_all(text, Loader=_NoAliasLoader):
            documents.append(document)
            if len(documents) > MAX_DOCUMENTS:
                raise _refuse(gettext('The file holds more than %(max)s documents.', max=MAX_DOCUMENTS))
    except _AliasRefused:
        raise _refuse(gettext('The file uses a YAML alias (*name); a plain manifest or OpenAPI document has none.')) \
            from None
    except yaml.YAMLError:
        raise _refuse(gettext('The file is not valid YAML (a custom tag counts as invalid).')) from None
    except RecursionError:
        raise _refuse(gettext('The file is nested too deep.')) from None
    return documents


def _items(documents: list) -> list:
    """(doc_no, item) for every document, a `List` document unpacked into its items; the depth and count checked."""
    items, count = [], 0
    for doc_no, document in enumerate(documents, start=1):
        if _depth(document) > MAX_DEPTH:
            raise _refuse(gettext('The file is nested too deep.'))
        if isinstance(document, dict) and document.get('kind') == 'List' and isinstance(document.get('items'), list):
            unpacked = [(doc_no if len(documents) > 1 else index, item)
                        for index, item in enumerate(document['items'], start=1)]
        else:
            unpacked = [(doc_no, document)]
        count += len(unpacked)
        if count > MAX_DOCUMENTS:
            raise _refuse(gettext('The file holds more than %(max)s documents.', max=MAX_DOCUMENTS))
        items.extend(unpacked)
    return items


def _classify(item) -> Optional[str]:
    """'ingress', 'httproute', 'openapi', or None for a document the parser does not read."""
    if not isinstance(item, dict):
        return None
    kind, api_version = item.get('kind'), item.get('apiVersion')
    if kind == 'Ingress' and api_version in _INGRESS_VERSIONS:
        return 'ingress'
    if kind == 'HTTPRoute' and api_version in _HTTPROUTE_VERSIONS:
        return 'httproute'
    openapi = item.get('openapi')
    if isinstance(openapi, str) and openapi.startswith('3.'):
        return 'openapi'
    if str(item.get('swagger', '')) == '2.0':
        return 'openapi'
    return None


def _skipped_name(item) -> Optional[str]:
    """How a skipped document is counted: its kind, with the apiVersion when the kind is one we know by another
    version; None for an empty document (nothing to count)."""
    if item is None:
        return None
    if not isinstance(item, dict):
        return 'unknown'
    kind = _clean(item.get('kind'), 40) or 'unknown'
    if kind in ('Ingress', 'HTTPRoute'):
        return f'{kind} ({_clean(item.get("apiVersion"), 60) or "?"})'
    return kind


# -- the three readers ----------------------------------------------------------------------------------------------------

def _entry(kind, host, path, *, path_type, backend, namespace, resource, doc, ref, **extra) -> dict:
    row = {'kind': kind, 'host': host, 'path': path, 'path_type': _clean(path_type, 40), 'backend': _clean(backend),
           'namespace': _clean(namespace), 'resource': _clean(resource), 'doc': doc, 'ref': _clean(ref)}
    for key, value in extra.items():
        if value is None or value == '' or value == [] or value is False:
            continue
        row[key] = value
    return row


def _host(value, warnings, *, doc) -> Optional[str]:
    """A normalised host, or None (skipped with a warning): a wildcard, or one the rules could not take."""
    text = _clean(value)
    if '*' in text:
        warnings.add('wildcard_host', text, doc=doc)
        return None
    try:
        return routing.normalize_host(text)
    except routing.DastRouteError:
        warnings.add('invalid_host', text, doc=doc)
        return None


def _prefix(path, path_type, warnings, *, doc) -> Optional[tuple]:
    """(normalised prefix, the original path when it was cut) or None with a warning."""
    text, cut_from = _clean(path) or '/', None
    if path_type in ('ImplementationSpecific', 'RegularExpression') or _REGEX_META.search(text):
        head, cut = cut_regex(text)
        if cut:
            cut_from, text = text, head
    try:
        return routing.normalize_prefix(text), cut_from
    except routing.DastRouteError:
        warnings.add('invalid_path', text, doc=doc)
        return None


def _read_ingress(item, doc, warnings, entries):
    metadata = item.get('metadata') if isinstance(item.get('metadata'), dict) else {}
    name, namespace = metadata.get('name'), metadata.get('namespace')
    spec = item.get('spec') if isinstance(item.get('spec'), dict) else {}
    rules = spec.get('rules') if isinstance(spec.get('rules'), list) else []
    ruled_hosts = set()
    for rule_index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        if not rule.get('host'):
            warnings.add('host_missing', doc=doc)
            continue
        host = _host(rule.get('host'), warnings, doc=doc)
        if host is None:
            continue
        ruled_hosts.add(host)
        http = rule.get('http') if isinstance(rule.get('http'), dict) else {}
        paths = http.get('paths') if isinstance(http.get('paths'), list) else []
        for path_index, path in enumerate(paths):
            if not isinstance(path, dict):
                continue
            path_type = _clean(path.get('pathType'), 40) or 'ImplementationSpecific'
            prefix = _prefix(path.get('path'), path_type, warnings, doc=doc)
            if prefix is None:
                continue
            backend = path.get('backend') if isinstance(path.get('backend'), dict) else {}
            service = backend.get('service') if isinstance(backend.get('service'), dict) else {}
            port = service.get('port') if isinstance(service.get('port'), dict) else {}
            service_name = service.get('name')
            if not service_name and isinstance(backend.get('resource'), dict):
                warnings.add('backend_not_service', backend['resource'].get('name'), doc=doc)
            entries.append(_entry('ingress', host, prefix[0], path_type=path_type, backend=service_name,
                                  namespace=namespace, resource=name, doc=doc,
                                  ref=f'rules[{rule_index}].http.paths[{path_index}]',
                                  port=_clean(port.get('number') if port.get('number') is not None else port.get('name'), 40),
                                  cut_from=_clean(prefix[1]) if prefix[1] else None))
            _check_entries(entries)
    tls = spec.get('tls') if isinstance(spec.get('tls'), list) else []
    for tls_index, block in enumerate(tls):
        hosts = block.get('hosts') if isinstance(block, dict) and isinstance(block.get('hosts'), list) else []
        for host_index, raw in enumerate(hosts):
            host = _host(raw, warnings, doc=doc)
            if host is None or host in ruled_hosts:
                continue
            ruled_hosts.add(host)
            entries.append(_entry('ingress', host, '', path_type='tls', backend='', namespace=namespace, resource=name,
                                  doc=doc, ref=f'tls[{tls_index}].hosts[{host_index}]'))
            _check_entries(entries)


def _read_httproute(item, doc, warnings, entries):
    metadata = item.get('metadata') if isinstance(item.get('metadata'), dict) else {}
    name, namespace = metadata.get('name'), metadata.get('namespace')
    spec = item.get('spec') if isinstance(item.get('spec'), dict) else {}
    hostnames = spec.get('hostnames') if isinstance(spec.get('hostnames'), list) else []
    hosts = [host for host in (_host(raw, warnings, doc=doc) for raw in hostnames) if host]
    if not hosts:
        if not hostnames:
            warnings.add('no_hostnames', name, doc=doc)
        return
    rules = spec.get('rules') if isinstance(spec.get('rules'), list) else []
    for rule_index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        refs = [ref for ref in (rule.get('backendRefs') or []) if isinstance(ref, dict) and ref.get('name')]
        refs.sort(key=lambda ref: -(ref.get('weight') if isinstance(ref.get('weight'), int) else 1))
        backend = refs[0].get('name') if refs else ''
        others = [_clean(ref.get('name')) for ref in refs[1:]]
        matches = rule.get('matches') if isinstance(rule.get('matches'), list) and rule.get('matches') else [{}]
        for match_index, match in enumerate(matches):
            path = match.get('path') if isinstance(match, dict) and isinstance(match.get('path'), dict) else {}
            path_type = _clean(path.get('type'), 40) or 'PathPrefix'
            prefix = _prefix(path.get('value') or '/', path_type, warnings, doc=doc)
            if prefix is None:
                continue
            for host in hosts:
                entries.append(_entry('httproute', host, prefix[0], path_type=path_type, backend=backend,
                                      namespace=namespace, resource=name, doc=doc,
                                      ref=f'rules[{rule_index}].matches[{match_index}]',
                                      cut_from=_clean(prefix[1]) if prefix[1] else None, others=others or None))
                _check_entries(entries)


def _common_prefix(paths: list) -> str:
    """The path segments every key of `paths` starts with, strictly shorter than every path and stopping before a
    templated segment; '' when none."""
    split = []
    for key in paths:
        segments = [segment for segment in str(key).split('/') if segment]
        split.append(segments)
    if not split:
        return ''
    common = []
    for position in range(min(len(s) for s in split) - 1):   # strictly shorter than every path: an endpoint is no prefix
        segment = split[0][position]
        if _TEMPLATED_SEGMENT.search(segment) or any(s[position] != segment for s in split):
            break
        common.append(segment)
    return '/' + '/'.join(common) if common else ''


def _server_url(server) -> tuple:
    """(url with the defaults of its variables substituted, unresolved: bool)."""
    url = _clean(server.get('url') if isinstance(server, dict) else server, 1024)
    variables = server.get('variables') if isinstance(server, dict) and isinstance(server.get('variables'), dict) else {}

    def replace(match):
        variable = variables.get(match.group(1))
        default = variable.get('default') if isinstance(variable, dict) else None
        return _clean(default) if default not in (None, '') else match.group(0)
    resolved = _VARIABLE.sub(replace, url)
    return resolved, '{' in resolved


def _server_entry(resolved, common, title, version, path_count, doc, ref, warnings) -> Optional[dict]:
    """One row for one server: absolute -> host and path; relative -> empty host (`relative`)."""
    text = resolved.strip() or '/'
    if '://' in text:
        parts = routing.url_parts(text)
        if parts is None:
            warnings.add('invalid_host', text, doc=doc)
            return None
        host, path = parts
        if host.split(':')[0] in _LOCAL_HOSTS:
            warnings.add('local_server', text, doc=doc)
            return None
        relative = False
    else:
        host, path, relative = '', text if text.startswith('/') else '/' + text, True
    try:
        prefix = routing.normalize_prefix(path.rstrip('/') + common)
    except routing.DastRouteError:
        warnings.add('invalid_path', path + common, doc=doc)
        return None
    return _entry('openapi', host, prefix, path_type='server', backend=title, namespace='', resource=title, doc=doc,
                  ref=ref, title=_clean(title), version=version, server_url=_clean(text, 1024), path_count=path_count,
                  common_prefix=common or None, relative=relative)


def _read_openapi(item, doc, warnings, entries):
    info = item.get('info') if isinstance(item.get('info'), dict) else {}
    title = _clean(info.get('title')) or 'OpenAPI'
    paths = item.get('paths') if isinstance(item.get('paths'), dict) else {}
    if len(paths) > MAX_PATHS:
        raise _refuse(gettext('The document has more than %(max)s paths.', max=MAX_PATHS))
    if any(len(str(key)) > PATH_KEY_MAX for key in paths):
        raise _refuse(gettext('The document has a path longer than %(max)s characters.', max=PATH_KEY_MAX))
    common = _common_prefix(list(paths.keys()))
    if item.get('swagger') is not None:
        version = '2.0'
        schemes = item.get('schemes') if isinstance(item.get('schemes'), list) else []
        scheme = 'https' if 'https' in schemes or not schemes else _clean(schemes[0], 10)
        host, base = _clean(item.get('host')), _clean(item.get('basePath')) or '/'
        resolved = f'{scheme}://{host}{base}' if host else base
        entry = _server_entry(resolved, common, title, version, len(paths), doc, 'host + basePath', warnings)
        if entry is not None:
            entries.append(entry)
            _check_entries(entries)
        return
    version = _clean(item.get('openapi'), 20)
    servers = item.get('servers') if isinstance(item.get('servers'), list) else []
    if not servers:
        servers = [{'url': '/'}]
    for index, server in enumerate(servers):
        resolved, unresolved = _server_url(server)
        ref = f'servers[{index}].url'
        if unresolved:
            warnings.add('unresolved_server', resolved, doc=doc)
            continue
        entry = _server_entry(resolved, common, title, version, len(paths), doc, ref, warnings)
        if entry is not None:
            entries.append(entry)
            _check_entries(entries)


def _check_entries(entries):
    if len(entries) > MAX_ENTRIES:
        raise _refuse(gettext('The file gives more than %(max)s rows.', max=MAX_ENTRIES))


_READERS = {'ingress': _read_ingress, 'httproute': _read_httproute, 'openapi': _read_openapi}


def parse_source(data: bytes, filename: str = '') -> ParsedSource:
    """The rows of one loaded file (see the module docstring). Pure: no session, no I/O, nothing logged."""
    text = _decode(data)
    items = _items(_load_documents(text))
    warnings, entries, skipped, families = _Warnings(), [], Counter(), Counter()
    for doc, item in items:
        kind = _classify(item)
        if kind is None:
            name = _skipped_name(item)
            if name:
                skipped[name] += 1
            continue
        families[kind] += 1
        _READERS[kind](item, doc, warnings, entries)
    if not families:
        if skipped:
            listed = ', '.join(f'{name} ×{count}' for name, count in skipped.items())
            raise _refuse(gettext('No Ingress, HTTPRoute or OpenAPI document in the file; skipped unread: %(kinds)s.',
                                  kinds=listed))
        raise _refuse(gettext('No Ingress, HTTPRoute or OpenAPI document in the file.'))
    if 'openapi' in families and len(families) > 1:
        raise _refuse(gettext('A file holds Kubernetes manifests or OpenAPI documents, not both.'))
    if 'openapi' in families:
        kind = 'openapi'
    elif len(families) > 1:
        kind = 'k8s'
    else:
        kind = next(iter(families))
    return ParsedSource(kind=kind, entries=entries, warnings=warnings.rows(), skipped_kinds=dict(skipped))


# -- words for the page -------------------------------------------------------------------------------------------------

def kind_label(kind) -> str:
    return {'ingress': 'Ingress', 'httproute': 'HTTPRoute', 'k8s': 'Ingress + HTTPRoute', 'openapi': 'OpenAPI'}.get(
        kind, str(kind or ''))


def origin_label(origin) -> str:
    """Where a row came from, as the card says it: a load, CI, or the provider a repository was read through."""
    from services.integrations import providers
    if origin == 'upload':
        return gettext('Upload')
    if origin == 'ci':
        return 'CI'
    if origin == 'scan':
        # DAST-20-E: the OpenAPI document of a completed DAST API scan (`dast_api_spec.store_scanned_document`).
        return gettext('DAST API scan')
    return providers.label_of(origin) if origin else ''


def warning_text(warning: dict) -> str:
    """One warning of a source as the card says it, translated when the page renders."""
    code, value, count = warning.get('code'), warning.get('value', ''), warning.get('count') or 1
    times = f' (×{count})' if count > 1 else ''
    if code == 'wildcard_host':
        return gettext('Wildcard host %(value)s skipped: a rule cannot take a wildcard host.', value=value) + times
    if code == 'host_missing':
        return gettext('%(num)s Ingress rule without a host skipped: it answers every host.', num=count)
    if code == 'no_hostnames':
        return gettext("HTTPRoute %(value)s has no hostnames; skipped: it takes its Gateway's.", value=value)
    if code == 'unresolved_server':
        return gettext('Server %(value)s has a variable without a default; skipped.', value=value) + times
    if code == 'local_server':
        return gettext('Server %(value)s points at the machine itself; skipped.', value=value) + times
    if code == 'invalid_host':
        return gettext('%(value)s skipped: not a host a rule can take.', value=value) + times
    if code == 'invalid_path':
        return gettext('%(value)s skipped: not a path a rule can take.', value=value) + times
    if code == 'backend_not_service':
        return gettext('%(value)s is sent to a resource, not a Service; the row has no service name.', value=value)
    if code == 'skipped_kinds':
        return gettext('Skipped unread: %(kinds)s.', kinds=value)
    return _clean(value)


# -- storage --------------------------------------------------------------------------------------------------------------

@dataclass
class StoreResult:
    row: object
    superseded: list
    already_loaded: bool


def _utcnow():
    return datetime.now(timezone.utc)


def current_sources(session, product_id) -> list:
    """The Product's current source rows (not superseded, not removed), in load order (the evidence lines keep it)."""
    from models.native import NativeDastRouteSource
    return (session.query(NativeDastRouteSource)
            .filter(NativeDastRouteSource.product_id == product_id, NativeDastRouteSource.superseded_at.is_(None))
            .order_by(NativeDastRouteSource.created.asc(), NativeDastRouteSource.id.asc()).all())


def store_source(session, product_id, parsed: ParsedSource, *, label, fingerprint, actor, origin='upload',
                 project_id=None) -> StoreResult:
    """Store the rows of a parsed file for the Product. The same content already current is "already loaded" (no row,
    no audit); otherwise a new current row, and the current rows of the same (kind, label) get `superseded_at`.
    Flushes; the caller commits. Writes no rule."""
    from models.native import NativeDastRouteSource
    from utils.audit import log_action, principal_label
    label = _clean(label) or 'upload'
    existing = (session.query(NativeDastRouteSource)
                .filter(NativeDastRouteSource.product_id == product_id,
                        NativeDastRouteSource.fingerprint == fingerprint,
                        NativeDastRouteSource.superseded_at.is_(None)).first())
    if existing is not None:
        return StoreResult(existing, [], True)
    now = _utcnow()
    previous = (session.query(NativeDastRouteSource)
                .filter(NativeDastRouteSource.product_id == product_id, NativeDastRouteSource.kind == parsed.kind,
                        NativeDastRouteSource.label == label, NativeDastRouteSource.superseded_at.is_(None))
                .order_by(NativeDastRouteSource.id).all())
    for row in previous:
        row.superseded_at = now
    warnings = list(parsed.warnings)
    if parsed.skipped_kinds:
        warnings.append({'code': 'skipped_kinds', 'count': sum(parsed.skipped_kinds.values()),
                         'value': ', '.join(f'{name} ×{count}' for name, count in parsed.skipped_kinds.items())})
    row = NativeDastRouteSource(product_id=product_id, kind=parsed.kind, origin=origin, label=label,
                                project_id=project_id, fingerprint=fingerprint, entries=list(parsed.entries),
                                entry_count=len(parsed.entries), warnings=warnings or None,
                                created_by=principal_label(actor)[:255] if actor is not None else None)
    session.add(row)
    session.flush()
    superseded = [p.id for p in previous]
    detail = f'{parsed.kind} {label}: {len(parsed.entries)} rows, {len(warnings)} warnings, {origin}'
    if superseded:
        detail += '; supersedes ' + ', '.join(f'#{i}' for i in superseded)
    log_action('dast_route_source_load', target_type='dast_route_source', target_id=str(row.id), detail=detail,
               session=session, commit=False, actor=actor)
    return StoreResult(row, superseded, False)


def remove_source(session, product_id, source_id, *, actor):
    """Close a source: its rows stop feeding suggestions; the row stays with its date. A second remove changes
    nothing. DastRouteError when the row is not this Product's. Flushes; the caller commits."""
    from models.native import NativeDastRouteSource
    from utils.audit import log_action
    row = session.get(NativeDastRouteSource, source_id)
    if row is None or row.product_id != product_id:
        raise routing.DastRouteError(gettext('The source does not exist.'))
    if row.superseded_at is not None:
        return row
    row.superseded_at = _utcnow()
    session.flush()
    log_action('dast_route_source_remove', target_type='dast_route_source', target_id=str(row.id),
               detail=f'{row.kind} {row.label}: {row.entry_count} rows', session=session, commit=False, actor=actor)
    return row


CLOSED_SHOWN = 10


def list_sources(session, product_id) -> list:
    """The Sources card: every current row and the last `CLOSED_SHOWN` closed ones, as dicts with `status` (`current`,
    `superseded` when a later load of the same kind and label replaced it, `removed` otherwise)."""
    from models.native import NativeDastRouteSource
    rows = (session.query(NativeDastRouteSource).filter(NativeDastRouteSource.product_id == product_id)
            .order_by(NativeDastRouteSource.created.desc(), NativeDastRouteSource.id.desc()).all())
    listed, closed = [], 0
    for row in rows:
        if row.superseded_at is None:
            status = 'current'
        else:
            closed += 1
            if closed > CLOSED_SHOWN:
                continue
            # Replaced by a later load of the same kind and label (store_source closes the old row and inserts the
            # new one in one transaction, so the new row's `created` is not before the old row's `superseded_at`).
            replaced = any(other.id > row.id and other.kind == row.kind and other.label == row.label
                           and other.created is not None
                           and _naive(other.created) >= _naive(row.superseded_at) for other in rows)
            status = 'superseded' if replaced else 'removed'
        listed.append({'id': row.id, 'kind': row.kind, 'kind_label': kind_label(row.kind), 'label': row.label,
                       'origin': row.origin, 'origin_label': origin_label(row.origin), 'rows': row.entry_count,
                       'by': row.created_by, 'at': row.created, 'closed_at': row.superseded_at, 'status': status,
                       'project': row.project.name if row.project is not None else None,
                       'warnings': [warning_text(w) for w in (row.warnings or [])]})
    return listed


def _naive(value):
    return value.replace(tzinfo=None) if getattr(value, 'tzinfo', None) is not None else value


#: K11 (a): a closed source row (superseded by a later load, or removed) is kept this long after it closed, then the
#: weekly prune job deletes it. A code constant, not a setting. The Sources card says the same number.
DAST_SOURCE_RETENTION_DAYS = 90
#: Rows per DELETE statement, and statements per call: a backlog cannot hold the weekly job; the next pass finishes it.
SOURCE_PRUNE_BATCH = 500
SOURCE_PRUNE_MAX_BATCHES = 40


def prune_closed_sources(session, *, now=None, days=DAST_SOURCE_RETENTION_DAYS, batch=SOURCE_PRUNE_BATCH,
                         max_batches=SOURCE_PRUNE_MAX_BATCHES) -> int:
    """Delete the source rows that closed more than `days` days before `now` (`superseded_at` is the close time of a
    Remove and of a later load alike). Commits per batch, oldest close first. The rows deleted.

    A current row (`superseded_at` NULL) is never matched, whatever its age. Only this table is written: the rules,
    the dismissals and the audit rows stay (a rule never depends on a source, a dismissal is per host and prefix, and
    the audit row is the record of the load and the Remove). At most `batch` rows a statement and `max_batches`
    statements a call.
    """
    from sqlalchemy import delete, select
    from models.native import NativeDastRouteSource as Source
    cutoff = _naive((now or _utcnow()) - timedelta(days=days))
    deleted = 0
    for _batch in range(max_batches):
        ids = (select(Source.id)
               .where(Source.superseded_at.is_not(None), Source.superseded_at < cutoff)
               .order_by(Source.superseded_at, Source.id).limit(batch))
        removed = session.execute(
            delete(Source).where(Source.id.in_(ids)).execution_options(synchronize_session=False)).rowcount or 0
        session.commit()
        deleted += removed
        if removed < batch:
            break
    return deleted


# -- DAST-04 part 4: reading from a Project's repository (S5), on request --------------------------------------------------

#: What the repository read looks for (plan "GitLab çekme (S5)"); code constants, not settings. The OpenAPI names and
#: the manifests whose name says Ingress or HTTPRoute, at the repository root or under one of the search directories
#: (at most `REPOSITORY_MAX_DEPTH` directories deep); at most `REPOSITORY_MAX_FILES` files are read per fetch.
REPOSITORY_OPENAPI_NAMES = frozenset({'openapi.yaml', 'openapi.yml', 'openapi.json',
                                      'swagger.yaml', 'swagger.yml', 'swagger.json'})
REPOSITORY_SEARCH_DIRS = frozenset({'docs', 'api', 'k8s', 'deploy', 'manifests'})
REPOSITORY_MANIFEST_NAME = re.compile(r'(ingress|httproute)[^/]*\.(ya?ml|json)$', re.IGNORECASE)
REPOSITORY_MAX_FILES = 20
REPOSITORY_MAX_DEPTH = 6
#: A Helm chart's templates (`charts/**/templates/*`) are skipped unread: they do not resolve without the chart's
#: values. A file read from anywhere else that still holds a template marker is skipped after the read, with the
#: same reason.
_HELM_DIRS = frozenset({'charts', 'chart'})
TEMPLATE_MARKER = '{{'
#: The providers whose connections read a repository's tree and files here: GitLab through `GitLabService`, GitHub,
#: Azure DevOps and Bitbucket through their `ScmProvider` (INTG-04 / INTG-07 / INTG-08 part C; Bitbucket since DAST-04
#: part 5). Any other provider is refused with a sentence rather than reported as "nothing found".
FILE_READING_PROVIDERS = ('gitlab', 'github', 'azure_devops', 'bitbucket')


@dataclass
class PathSelection:
    """What `select_repository_paths` picked out of a tree listing: the paths to read (sorted, at most
    `REPOSITORY_MAX_FILES`), how many matched before the cap, how many were left past it, and how many Helm templates
    were passed over unread."""
    selected: list
    matched: int
    cut: int
    helm: int


def select_repository_paths(paths) -> PathSelection:
    """The repository paths worth reading for routing suggestions (pure). A path qualifies by its name
    (`REPOSITORY_OPENAPI_NAMES`, or `REPOSITORY_MANIFEST_NAME`) and its place (the root, or under a
    `REPOSITORY_SEARCH_DIRS` directory, at most `REPOSITORY_MAX_DEPTH` deep). A matching name under a Helm chart's
    `templates` directory is counted in `helm` and not read; `.git/` is never looked at."""
    selected, helm = set(), 0
    for raw in paths or []:
        path = str(raw or '').strip().lstrip('/')
        segments = path.split('/')
        if not path or not all(segments) or segments[0] == '.git':
            continue
        name = segments[-1].lower()
        if name not in REPOSITORY_OPENAPI_NAMES and not REPOSITORY_MANIFEST_NAME.search(name):
            continue
        directories = segments[:-1]
        if 'templates' in directories and _HELM_DIRS & set(directories):
            helm += 1
            continue
        if directories and (directories[0] not in REPOSITORY_SEARCH_DIRS or len(directories) > REPOSITORY_MAX_DEPTH):
            continue
        selected.add(path)
    ordered = sorted(selected)
    return PathSelection(ordered[:REPOSITORY_MAX_FILES], len(ordered), max(len(ordered) - REPOSITORY_MAX_FILES, 0),
                         helm)


class _GitLabReader:
    """The three reads over a `GitLabService` (the application's bridge, or one for the saved connection)."""

    def __init__(self, service):
        self.service = service

    def resolve_ref(self, repository, ref):
        return self.service.resolve_ref(repository, ref)

    def list_tree(self, repository, sha):
        return self.service.list_repository_tree(repository, sha)

    def get_file(self, repository, path, sha):
        return self.service.get_file_content(repository, path, ref=sha)


class _ProviderReader:
    """The three reads over a connection's `ScmProvider` (GitHub, Azure DevOps)."""

    def __init__(self, provider):
        self.provider = provider

    def resolve_ref(self, repository, ref):
        return self.provider.resolve_ref(repository, ref)

    def list_tree(self, repository, sha):
        return self.provider.list_tree(repository, sha)

    def get_file(self, repository, path, sha):
        return self.provider.get_file(repository, path, sha)


def _not_supported(provider):
    from services.integrations import providers
    return DastRouteSourceError(
        N_('Reading files from %(provider)s repositories is not supported for this repository yet; load the document '
           'as a file instead.'), provider=providers.label_of(provider))


def repository_reader(connection):
    """The reader for `connection` (`services.manual_scan_scm_service._gitlab_client`'s dispatch, for the three reads
    this part makes): GitLab through the `GitLabService` that serves the connection, GitHub and Azure DevOps through
    the connection's own provider. A provider outside `FILE_READING_PROVIDERS` is refused with a sentence before
    anything is sent."""
    from services.integrations import connections
    if connection.provider not in FILE_READING_PROVIDERS:
        raise _not_supported(connection.provider)
    if connection.provider == 'gitlab':
        from flask import current_app, has_app_context
        from services.gitlab_service import service_for
        bridge = current_app.config.get('GITLAB_SERVICE') if has_app_context() else None
        return _GitLabReader(service_for(connection, bridge=bridge,
                                         settings_service=getattr(bridge, 'settings_service', None)))
    provider = connections.scm_provider(connection, client=False)
    if provider is None:
        raise _not_supported(connection.provider)
    return _ProviderReader(provider)


def _repository_environment(project):
    """The Environment a Project's repository is read from: the first one (by id) with an address, as
    `FindingsService.resolve_gitlab_path` reads them; None when no Environment has one."""
    with_address = [environment for environment in (project.environments or [])
                    if (getattr(environment, 'source_code_management_uri', None) or '').strip()]
    with_address.sort(key=lambda environment: environment.id or 0)
    return with_address[0] if with_address else None


def resolve_project_repository(project):
    """(target, connection) for the Project's repository: `manual_scan_service.resolve_scm_target`'s dict (`host`,
    `project_path`, `connection_id`) and the enabled SCM connection of its host, or `DastRouteSourceError` saying why
    nothing can be read (no address, an address with a credential, a host without a connection, a disabled connection,
    a provider that reads no files here). Reads the database; sends nothing."""
    from services import manual_scan_service as ms
    from services.integrations import connections
    environment = _repository_environment(project)
    if environment is None:
        raise DastRouteSourceError(N_('%(project)s has no repository address on any of its Environments; set one '
                                      'in the Environment settings, or load the document as a file.'),
                                   project=project.name)
    try:
        target = ms.resolve_scm_target(environment)
    except ms.ManualScanError as exc:
        raise DastRouteSourceError(exc.msgid, **exc.params) from None
    connection = connections.by_host(target['host'])
    if connection is None:
        raise DastRouteSourceError(N_('There is no connection for %(host)s: add one in Integrations › Connections.'),
                                   host=target['host'])
    if connection.provider not in FILE_READING_PROVIDERS:
        raise _not_supported(connection.provider)
    return target, connection


def repository_projects(session, product_id) -> list:
    """The Sources card's Project picker: every Project of the Product with a repository address, as dicts (`id`,
    `name`, `repository` as host/path, `provider_label`, `readable`, `reason`). A Project whose repository cannot be
    read now (no connection for its host, a disabled one, a provider that reads no files here) is listed with the
    reason, so the person sees why it is not offered. Sends nothing."""
    from models.native import NativeProject
    from services.integrations import providers
    listed = []
    projects = (session.query(NativeProject).filter(NativeProject.prod_type_id == product_id)
                .order_by(NativeProject.name).all())
    for project in projects:
        environment = _repository_environment(project)
        if environment is None:
            continue
        entry = {'id': project.id, 'name': project.name,
                 'repository': _address_label(environment.source_code_management_uri),
                 'provider_label': None, 'readable': True, 'reason': None}
        try:
            target, connection = resolve_project_repository(project)
        except DastRouteSourceError as exc:
            entry.update(readable=False, reason=exc.user_message())
        else:
            entry.update(repository=f"{target['host']}/{target['project_path']}",
                         provider_label=providers.label_of(connection.provider))
        listed.append(entry)
    return listed


def _address_label(uri) -> str:
    """host/path of a repository address, without its scheme and without any login it carries."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(str(uri or '').strip())
    except ValueError:
        return ''
    host = parts.hostname or ''
    return _clean(f"{host}{parts.path}".rstrip('/')) if host else _clean(uri)


@dataclass
class RepositoryFetch:
    """What one fetch did: the repository it read (`repository` is the path on `host`, `provider` the connection's),
    the SHA `ref` resolved to, the `StoreResult` per file stored (or already loaded), the files passed over
    (`skipped`: (path, code, text) with code `templated`, `unreadable` or `refused`), whether the tree listing was cut
    (`truncated`), how many paths it listed, how many matched, how many matched past the file cap (`cut`) and how many
    Helm templates were passed over unread (`helm`)."""
    project: object
    repository: str
    host: str
    provider: str
    ref: str
    sha: str
    stored: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    truncated: bool = False
    listed: int = 0
    matched: int = 0
    cut: int = 0
    helm: int = 0


def fetch_from_repository(session, product_id, project_id, ref, *, actor, reader=None) -> RepositoryFetch:
    """Read the routing documents of the Project's repository at `ref` and store them as sources of the Product
    (part 4, S5). The ref is resolved to a SHA first, so every file comes from one commit; the tree is listed once;
    the files `select_repository_paths` picks are read through `reader` (the connection's, from `repository_reader`,
    unless a caller gives one) and stored with the provider as `origin` and the Project as `project_id`. A file that
    holds a template marker, cannot be read, or is refused by the parser is skipped with its reason. The fetch is
    audited as `dast_route_source_fetch` whatever it stored. Flushes; the caller commits. Writes no rule.

    `DastRouteError` for a Project that is not the Product's; `DastRouteSourceError` (a message for the person) for a
    bad ref, a repository that cannot be resolved or read, or a ref the host does not know."""
    from models.native import NativeProject
    from services import manual_scan_service as ms
    from utils.audit import log_action
    project = session.get(NativeProject, project_id) if project_id is not None else None
    if project is None or project.prod_type_id != product_id:
        raise routing.DastRouteError(gettext('The Project does not belong to this Product.'))
    try:
        ref = ms.validate_ref(ref)
    except ms.ManualScanError as exc:
        raise DastRouteSourceError(exc.msgid, **exc.params) from None
    target, connection = resolve_project_repository(project)
    reader = reader or repository_reader(connection)
    repository = target['project_path']
    sha = reader.resolve_ref(repository, ref)
    if not sha:
        raise DastRouteSourceError(
            N_('Could not resolve %(ref)s in %(repository)s; check that the branch or tag exists and that the '
               'connection can read the repository.'), ref=ref, repository=repository)
    try:
        sha = ms.validate_commit_sha(sha)
    except ms.ManualScanError as exc:
        raise DastRouteSourceError(exc.msgid, **exc.params) from None
    paths, truncated = reader.list_tree(repository, sha)
    selection = select_repository_paths(paths)
    result = RepositoryFetch(project=project, repository=repository, host=target['host'],
                             provider=connection.provider, ref=ref, sha=sha, truncated=bool(truncated),
                             listed=len(paths or []), matched=selection.matched, cut=selection.cut,
                             helm=selection.helm)
    for path in selection.selected:
        content = reader.get_file(repository, path, sha)
        if content is None:
            result.skipped.append((path, 'unreadable', None))
            continue
        data = content if isinstance(content, bytes) else str(content).encode('utf-8')
        if TEMPLATE_MARKER.encode() in data:
            result.skipped.append((path, 'templated', None))
            continue
        try:
            parsed = parse_source(data, path)
        except DastRouteSourceError as exc:
            result.skipped.append((path, 'refused', exc.user_message()))
            continue
        result.stored.append(store_source(session, product_id, parsed, label=f'{repository}:{path}@{ref}',
                                          fingerprint=fingerprint(data), actor=actor, origin=connection.provider,
                                          project_id=project.id))
    new = sum(1 for stored in result.stored if not stored.already_loaded)
    detail = (f'{connection.provider} {repository}@{ref} ({sha[:12]}): {len(result.stored)} stored ({new} new, '
              f'{len(result.stored) - new} already loaded), {len(result.skipped)} skipped, {result.matched} matched '
              f'of {result.listed} listed')
    if result.truncated:
        detail += '; tree truncated'
    if result.cut:
        detail += f'; {result.cut} past the cap of {REPOSITORY_MAX_FILES}'
    if result.helm:
        detail += f'; {result.helm} Helm templates skipped'
    log_action('dast_route_source_fetch', target_type='n_product', target_id=str(project.id), detail=detail,
               session=session, commit=False, actor=actor)
    return result
