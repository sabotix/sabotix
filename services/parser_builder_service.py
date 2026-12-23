"""The parser builder's in-memory checks (PARSE-14 part 1): a dry run of a v2 definition against a sample report, and
the comparison of two runs of one scanner.

Nothing here touches the database. The identity hash is the import's own (`DedupService.compute_hash`) computed with
the definition's `dedup_fields` passed explicitly, so no session is needed and no row is read or written. The sample
stays in memory and is capped by `PARSER_SAMPLE_MAX_BYTES` (a code constant: a sample is not an import, whose own limit
is `SCAN_IMPORT_MAX_BYTES`). Everything the report says is data: the preview holds strings for a template to escape.
"""
import re
from collections import Counter
from dataclasses import asdict, dataclass, field

from services import parser_definition_schema as schema
from services.dedup_service import DedupService
from services.parsers import ParseError
from services.parsers.severity_words import SEVERITIES
from services.parsers.universal_v2 import run_definition

#: A builder sample's size cap. A sample is one report of a scanner, not an import.
PARSER_SAMPLE_MAX_BYTES = 8 * 1024 * 1024
PREVIEW_ROWS = 25
#: The most rows a "show all" preview carries (the wizard pages them client-side); beyond it the report says how
#: many it left out.
PREVIEW_ALL_MAX = 2000
TOP_COLLISIONS = 5
TOP_WORDS = 10
WORD_WIDTH = 40
#: Names of report keys that usually hold a run-specific or time value; an identity read from one is warned about.
VOLATILE_KEY_RE = re.compile(
    r'(?i)(uuid|guid|(?:run|scan|report|job|execution|build)[_.-]?id|timestamp|created|started|finished|time|date)')


@dataclass
class DryRunReport:
    ok: bool
    errors: list = field(default_factory=list)
    total: int = 0
    section_counts: dict = field(default_factory=dict)
    field_coverage: dict = field(default_factory=dict)
    severity_counts: dict = field(default_factory=dict)
    unrecognised_words: dict = field(default_factory=dict)
    uid: dict = field(default_factory=dict)
    hash: dict = field(default_factory=dict)
    preview: list = field(default_factory=list)
    notes: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    summary: str = ''
    #: Rows the preview leaves out (the report has more rows than the preview shows).
    preview_truncated: int = 0

    def to_dict(self):
        return asdict(self)


@dataclass
class RunComparison:
    key: str = 'uid'
    errors: list = field(default_factory=list)
    first_total: int = 0
    second_total: int = 0
    first_stored: int = 0
    second_stored: int = 0
    common: int = 0
    only_first: int = 0
    only_second: int = 0
    volatile: bool = False
    summary: str = ''

    def to_dict(self):
        return asdict(self)


def _check_sample(content, filename):
    size = len(content) if isinstance(content, (bytes, bytearray)) else len(str(content).encode('utf-8'))
    if size > PARSER_SAMPLE_MAX_BYTES:
        return [f'{filename}: the sample is {size} bytes; a builder sample is at most {PARSER_SAMPLE_MAX_BYTES} bytes']
    return []


def _problems(doc):
    return [f'{p.path}: {p.message}' for p in schema.validate(doc)]


def _run(doc, content, filename, scanner):
    """(run, errors): the interpreter's run, or the reason there is none."""
    errors = _check_sample(content, filename)
    if errors:
        return None, errors
    try:
        return run_definition(doc, content, filename, scanner=scanner), []
    except ParseError as exc:
        return None, [str(exc)]


def _hashes(findings, fields, scanner):
    dedup = DedupService(None)
    return [dedup.compute_hash(finding, scanner, fields=list(fields)) for finding in findings]


def _collisions(values):
    """({value: count} of repeated values, rows that take part) for the non-empty values, in row order."""
    counts = Counter(v for v in values if v)
    repeated = {v: c for v, c in counts.items() if c > 1}
    return counts, repeated


def identity_warnings(doc) -> list:
    """Dedup sources whose report key looks run-specific (`VOLATILE_KEY_RE`): warnings, not rejections."""
    dedup = set(doc.get('dedup_fields') or [])
    wanted = {schema.ATTRIBUTE_TO_OUTPUT.get(f, f) for f in dedup}
    warnings = []
    for section in doc.get('sections') or []:
        fields = section.get('fields') if isinstance(section, dict) and isinstance(section.get('fields'), dict) else {}
        for name in sorted(fields):
            if name not in wanted:
                continue
            for path in schema.source_paths(fields[name]):
                if VOLATILE_KEY_RE.search(path):
                    warnings.append(f"section '{section.get('name')}': {name} reads '{path}', which looks like a "
                                    f"run-specific or time value; an identity built on it never repeats between runs")
    return warnings


def dry_run(doc, content, filename, *, scanner='custom', preview_rows=PREVIEW_ROWS) -> DryRunReport:
    """Run `doc` over `content` in memory and report what an import would see. Never raises for the admin's input.

    `preview_rows` bounds the preview (`None`: every row up to `PREVIEW_ALL_MAX`, for the wizard's "show all").
    """
    limit = PREVIEW_ALL_MAX if preview_rows is None else preview_rows
    errors = _problems(doc)
    if errors:
        return DryRunReport(ok=False, errors=errors, summary='The definition is not valid.')
    run, errors = _run(doc, content, filename, scanner)
    if errors:
        return DryRunReport(ok=False, errors=errors, summary='The sample could not be read.')

    findings = run.findings
    total = len(findings)
    coverage = {}
    for name in schema.OUTPUT_FIELDS:
        filled = run.filled.get(name, 0)
        coverage[name] = {'filled': filled, 'total': total, 'pct': round(100 * filled / total) if total else 0}
    severity_counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
    words = {word[:WORD_WIDTH]: count for word, count in run.unrecognised.most_common(TOP_WORDS)}

    uids = [f.unique_id_from_tool for f in findings]
    uid_counts, uid_repeated = _collisions(uids)
    uid_report = {
        'filled': sum(1 for u in uids if u),
        'unique': len(uid_counts),
        'collisions': [{'value': v, 'count': c} for v, c in
                       sorted(uid_repeated.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_COLLISIONS]],
        'collided_rows': sum(uid_repeated.values()),
    }

    fields = list(doc.get('dedup_fields') or [])
    hashes = _hashes(findings, fields, scanner)
    hash_counts = Counter(hashes)
    groups = {}
    for row, value in enumerate(hashes, start=1):
        if hash_counts[value] > 1:
            groups.setdefault(value, []).append(row)
    hash_report = {
        'fields': fields,
        'unique': len(hash_counts),
        'collisions': [{'count': len(rows), 'rows': rows} for rows in
                       sorted(groups.values(), key=lambda rows: (-len(rows), rows))[:TOP_COLLISIONS]],
        'stored_findings': len(hash_counts),
    }
    collided_rows = sum(len(rows) for rows in groups.values())

    preview = []
    for row, (finding, section, digest) in enumerate(zip(findings, run.sections, hashes), start=1):
        if row > limit:
            break
        component = ' '.join(part for part in (finding.component_name, finding.component_version) if part)
        preview.append({
            'row': row, 'section': section, 'title': finding.title, 'severity': finding.severity,
            'component': component, 'file_path': finding.file_path, 'line': finding.line, 'cve': finding.cve,
            'cwe': finding.cwe, 'uid': finding.unique_id_from_tool, 'hash': digest,
        })

    stored = hash_report['stored_findings']
    summary = (f'{total} rows read; {stored} findings would be stored'
               + (f' ({collided_rows} rows share an identity with another row and collapse)' if collided_rows else '')
               + '.')
    return DryRunReport(ok=True, errors=[], total=total, section_counts=dict(run.section_counts),
                        field_coverage=coverage, severity_counts=severity_counts, unrecognised_words=words,
                        uid=uid_report, hash=hash_report, preview=preview, notes=dict(run.notes),
                        warnings=identity_warnings(doc), summary=summary, preview_truncated=total - len(preview))


def _keys(run, key, fields, scanner):
    """(identity set, stored count) of one run under `key`."""
    if key == 'uid':
        uids = [f.unique_id_from_tool for f in run.findings]
        identities = {u for u in uids if u}
        return identities, len(identities) + sum(1 for u in uids if not u)
    hashes = set(_hashes(run.findings, fields, scanner))
    return hashes, len(hashes)


def compare_runs(doc, first, second, first_name, second_name, *, scanner='custom') -> RunComparison:
    """What a re-import of `second` after `first` would do under `doc`: identities in common, new ones, and the ones
    only the first run has (which a custom parser never closes). `volatile` when two non-empty runs share nothing."""
    errors = _problems(doc)
    if errors:
        return RunComparison(errors=errors, summary='The definition is not valid.')
    fields = list(doc.get('dedup_fields') or [])
    key = 'uid' if fields == ['unique_id_from_tool'] else 'hash'
    run_a, errors_a = _run(doc, first, first_name, scanner)
    run_b, errors_b = _run(doc, second, second_name, scanner)
    if errors_a or errors_b:
        return RunComparison(key=key, errors=errors_a + errors_b, summary='A sample could not be read.')
    keys_a, stored_a = _keys(run_a, key, fields, scanner)
    keys_b, stored_b = _keys(run_b, key, fields, scanner)
    common = len(keys_a & keys_b)
    only_a, only_b = len(keys_a - keys_b), len(keys_b - keys_a)
    volatile = bool(run_a.findings) and bool(run_b.findings) and common == 0
    summary = (f'{common} identities match across the two runs; {only_b} would be new findings; {only_a} exist only in '
               f'the first run and stay open (a custom parser never closes findings).')
    if volatile:
        sources = ', '.join(sorted({p for section in doc['sections']
                                    for name, spec in section['fields'].items()
                                    if name in {schema.ATTRIBUTE_TO_OUTPUT.get(f, f) for f in fields}
                                    for p in schema.source_paths(spec)})) or '(none)'
        summary += (f' The identity never repeats between runs: check the fields behind '
                    f"{'unique_id' if key == 'uid' else ', '.join(fields)} ({sources}).")
    return RunComparison(key=key, errors=[], first_total=len(run_a.findings), second_total=len(run_b.findings),
                         first_stored=stored_a, second_stored=stored_b, common=common, only_first=only_a,
                         only_second=only_b, volatile=volatile, summary=summary)


# =====================================================================================================================
# Part 2: the wizard's services. The structure of a sample (what the Inspect step shows), the first guess from key
# names (the manual path's starting point), the v1 → v2 conversion, the coded parser request, the AI step's state
# (K2 b, K3 b, K4 a), and the writes: activation, revisions, rollback, the identity-change block (K5 a).
# =====================================================================================================================
import csv as _csv
import io as _io
import json as _json
from datetime import datetime as _datetime, timezone as _timezone

STRUCTURE_MAX_DEPTH = 6
STRUCTURE_MAX_KEYS = 200
#: Items of one array the structure and the guess look at; a longer array says nothing new about its shape.
STRUCTURE_SAMPLE_ITEMS = 50
_UTF8_BOM = b'\xef\xbb\xbf'
_JSON_IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


@dataclass
class ArrayInfo:
    path: str
    count: int
    of_objects: bool
    keys: list = field(default_factory=list)
    #: The keys of the enclosing object (JSON), for the guess's ancestor rule.
    parent_keys: list = field(default_factory=list)


@dataclass
class Structure:
    format: str
    lines: list = field(default_factory=list)
    depth: int = 0
    keys: int = 0
    keys_shown: int = 0
    rows: int = 0
    arrays: list = field(default_factory=list)

    def to_dict(self):
        return {'format': self.format, 'lines': list(self.lines), 'depth': self.depth, 'keys': self.keys,
                'keys_shown': self.keys_shown, 'rows': self.rows,
                'arrays': [{'path': a.path, 'count': a.count, 'of_objects': a.of_objects} for a in self.arrays]}


# ---------------------------------------------------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------------------------------------------------

def detect_format(filename, content):
    """`json`, `xml` or `csv` from the bytes first and the file name second; None for an archive, a binary file or
    nothing we can read (the coded parser request is the way out then)."""
    raw = bytes(content or b'')
    if raw.startswith(_UTF8_BOM):
        raw = raw[len(_UTF8_BOM):]
    if not raw.strip():
        return None
    if raw.startswith(b'PK\x03\x04') or raw.startswith(b'PK\x05\x06') or b'\x00' in raw[:512]:
        return None
    head = raw[:4096].decode('utf-8', errors='replace').lstrip()
    if head.startswith('{') or head.startswith('['):
        try:
            _json.loads(raw.decode('utf-8', errors='replace'))
            return 'json'
        except ValueError:
            pass
    if head.startswith('<'):
        return 'xml'
    extension = (filename or '').rsplit('.', 1)[-1].lower() if '.' in (filename or '') else ''
    if extension in ('json', 'xml', 'csv'):
        return extension
    first_lines = [line for line in head.splitlines() if line.strip()][:3]
    if len(first_lines) >= 2 and all(',' in line for line in first_lines):
        return 'csv'
    return None


# ---------------------------------------------------------------------------------------------------------------------
# Structure: the shape of a report, without its values
# ---------------------------------------------------------------------------------------------------------------------

def _json_path_key(path, key):
    return f'{path}.{key}' if _JSON_IDENT_RE.match(key) else f"{path}['{key}']"


def _scalar_type(value):
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'boolean'
    if isinstance(value, (int, float)):
        return 'number'
    return 'string'


def _shape(value, path, arrays, parent_keys):
    """A merged description of `value`: {'kind': object|array|scalar, ...}; arrays of objects are recorded by path."""
    if isinstance(value, dict):
        return {'kind': 'object', 'keys': {str(k): _shape(v, _json_path_key(path, str(k)), arrays, list(map(str, value)))
                                          for k, v in value.items()}}
    if isinstance(value, list):
        of_objects = any(isinstance(item, dict) for item in value)
        # Registered before its items are walked, so an enclosing array comes before the arrays inside it.
        info = arrays.get(f'{path}[*]')
        if info is None:
            info = arrays[f'{path}[*]'] = ArrayInfo(path=f'{path}[*]', count=0, of_objects=of_objects,
                                                   parent_keys=list(parent_keys))
        info.count += len(value)
        info.of_objects = info.of_objects or of_objects
        merged = None
        for item in value[:STRUCTURE_SAMPLE_ITEMS]:
            merged = _merge(merged, _shape(item, f'{path}[*]', arrays, parent_keys))
        if merged and merged['kind'] == 'object':
            for key in merged['keys']:
                if key not in info.keys:
                    info.keys.append(key)
        return {'kind': 'array', 'items': merged}
    return {'kind': 'scalar', 'types': [_scalar_type(value)]}


def _merge(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a['kind'] == 'object' and b['kind'] == 'object':
        keys = dict(a['keys'])
        for key, shape in b['keys'].items():
            keys[key] = _merge(keys.get(key), shape)
        return {'kind': 'object', 'keys': keys}
    if a['kind'] == 'array' and b['kind'] == 'array':
        return {'kind': 'array', 'items': _merge(a.get('items'), b.get('items'))}
    if a['kind'] == 'scalar' and b['kind'] == 'scalar':
        return {'kind': 'scalar', 'types': a['types'] + [t for t in b['types'] if t not in a['types']]}
    return {'kind': 'scalar', 'types': sorted({*(a.get('types') or [a['kind']]), *(b.get('types') or [b['kind']])})}


def _count_keys(shape):
    if shape is None:
        return 0, 0
    if shape['kind'] == 'object':
        keys, depth = len(shape['keys']), 1
        for child in shape['keys'].values():
            k, d = _count_keys(child)
            keys += k
            depth = max(depth, 1 + d)
        return keys, depth
    if shape['kind'] == 'array':
        return _count_keys(shape.get('items'))
    return 0, 0


def _array_label(shape, count):
    items = shape.get('items')
    kind = 'empty' if items is None else (items['kind'] if items['kind'] != 'scalar' else '|'.join(items['types']))
    return f'[{kind} ×{count}]'


class _Renderer:
    def __init__(self, arrays):
        self.lines, self.shown, self.cut = [], 0, False
        self.arrays = arrays

    def render(self, shape, indent, depth, path):
        if shape['kind'] == 'object':
            keys = list(shape['keys'].items())
            for index, (key, child) in enumerate(keys):
                if self.cut:
                    return
                if self.shown >= STRUCTURE_MAX_KEYS:
                    self.lines.append(f'{indent}… {len(keys) - index} more keys')
                    self.cut = True
                    return
                self.shown += 1
                child_path = _json_path_key(path, key)
                label = f'{indent}"{key}": '
                if child['kind'] == 'scalar':
                    self.lines.append(label + '|'.join(child['types']))
                elif child['kind'] == 'object':
                    if depth >= STRUCTURE_MAX_DEPTH:
                        self.lines.append(label + '{…}')
                    else:
                        self.lines.append(label + '{')
                        self.render(child, indent + '  ', depth + 1, child_path)
                        self.lines.append(indent + '}')
                else:
                    info = self.arrays.get(f'{child_path}[*]')
                    count = info.count if info else 0
                    items = child.get('items')
                    if items is not None and items['kind'] == 'object':
                        if depth >= STRUCTURE_MAX_DEPTH:
                            self.lines.append(label + _array_label(child, count) + ' {…}')
                        else:
                            self.lines.append(label + _array_label(child, count) + ' {')
                            self.render(items, indent + '  ', depth + 1, f'{child_path}[*]')
                            self.lines.append(indent + '}')
                    else:
                        self.lines.append(label + _array_label(child, count))
        elif shape['kind'] == 'array':
            items = shape.get('items')
            info = self.arrays.get(f'{path}[*]')
            count = info.count if info else 0
            if items is not None and items['kind'] == 'object':
                self.lines.append(f'{indent}{_array_label(shape, count)} {{')
                self.render(items, indent + '  ', depth + 1, f'{path}[*]')
                self.lines.append(indent + '}')
            else:
                self.lines.append(f'{indent}{_array_label(shape, count)}')
        else:
            self.lines.append(indent + '|'.join(shape['types']))


def _xml_shape(element, path, arrays):
    """{'attrs': [...], 'children': {tag: (shape, count)}, 'text': bool}, merged over same-tag siblings."""
    shape = {'attrs': [a for a in element.attrib], 'children': {}, 'text': bool((element.text or '').strip())}
    counts = Counter()
    for child in element:
        tag = _local(child.tag)
        counts[tag] += 1
        child_shape = _xml_shape(child, f'{path}/{tag}', arrays)
        if tag in shape['children']:
            shape['children'][tag] = _xml_merge(shape['children'][tag], child_shape)
        else:
            shape['children'][tag] = child_shape
    for tag, count in counts.items():
        key = f'.//{tag}'
        child = shape['children'][tag]
        info = arrays.get(key)
        if info is None:
            info = arrays[key] = ArrayInfo(path=key, count=0, of_objects=bool(child['attrs'] or child['children']))
        info.count += count
        for name in [f'@{a}' for a in child['attrs']] + list(child['children']):
            if name not in info.keys:
                info.keys.append(name)
    return shape


def _xml_merge(a, b):
    attrs = a['attrs'] + [x for x in b['attrs'] if x not in a['attrs']]
    children = dict(a['children'])
    for tag, shape in b['children'].items():
        children[tag] = _xml_merge(children[tag], shape) if tag in children else shape
    return {'attrs': attrs, 'children': children, 'text': a['text'] or b['text']}


def _local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else str(tag)


def structure(content, fmt, filename) -> Structure:
    """The shape of `content` under `fmt`: keys, types and counts, never a value. `ParseError` when unreadable."""
    from services.parsers.universal_v2 import load_payload
    payload = load_payload(fmt, content, filename)
    if fmt == 'json':
        arrays = {}
        shape = _shape(payload, '$', arrays, [])
        renderer = _Renderer(arrays)
        if shape['kind'] == 'object':
            renderer.lines.append('{')
            renderer.render(shape, '  ', 1, '$')
            renderer.lines.append('}')
        else:
            renderer.render(shape, '', 1, '$')
        keys, depth = _count_keys(shape)
        return Structure(format='json', lines=renderer.lines, depth=depth, keys=keys, keys_shown=renderer.shown,
                         arrays=list(arrays.values()))
    if fmt == 'xml':
        arrays = {}
        shape = _xml_shape(payload, '', arrays)

        class _Out:
            lines, shown, cut, counts = [], 0, False, {}
        out = _Out()
        # Child counts under one parent shape: the array table already holds them per tag.
        for info in arrays.values():
            out.counts[(None, info.path)] = info.count
        root_tag = _local(payload.tag)

        def _lines(tag, node, count, indent, depth):
            if out.shown >= STRUCTURE_MAX_KEYS:
                if not out.cut:
                    out.lines.append(f'{indent}… more elements')
                    out.cut = True
                return
            out.shown += 1
            attrs = ''.join(f' @{a}' for a in node['attrs'])
            text = ' text' if node['text'] else ''
            if node['children'] and depth < STRUCTURE_MAX_DEPTH:
                out.lines.append(f'{indent}<{tag} ×{count}{attrs}>{text}')
                for child_tag, child in node['children'].items():
                    _lines(child_tag, child, arrays[f'.//{child_tag}'].count, indent + '  ', depth + 1)
            elif node['children']:
                out.lines.append(f'{indent}<{tag} ×{count}{attrs}> …')
            else:
                out.lines.append(f'{indent}<{tag} ×{count}{attrs}>{text}')
        _lines(root_tag, shape, 1, '', 1)
        keys = sum(len(info.keys) for info in arrays.values()) + len(shape['attrs'])
        return Structure(format='xml', lines=out.lines, depth=max(1, max((p.count('/') for p in arrays), default=1)),
                         keys=keys, keys_shown=out.shown, arrays=list(arrays.values()))
    rows = payload
    headers = list(rows[0].keys()) if rows else []
    if not headers:
        text = content.decode('utf-8', errors='replace') if isinstance(content, (bytes, bytearray)) else content
        try:
            headers = next(_csv.reader(_io.StringIO(text)))
        except (StopIteration, _csv.Error):
            headers = []
    lines = [f'rows: {len(rows)}'] + [f'column: {h}' for h in headers[:STRUCTURE_MAX_KEYS]]
    if len(headers) > STRUCTURE_MAX_KEYS:
        lines.append(f'… {len(headers) - STRUCTURE_MAX_KEYS} more columns')
    arrays = [ArrayInfo(path='', count=len(rows), of_objects=True, keys=list(headers))]
    return Structure(format='csv', lines=lines, depth=1, keys=len(headers), keys_shown=min(len(headers), STRUCTURE_MAX_KEYS),
                     rows=len(rows), arrays=arrays)


# ---------------------------------------------------------------------------------------------------------------------
# First guess from key names (the manual path's starting point; no model involved)
# ---------------------------------------------------------------------------------------------------------------------

def _norm_key(key):
    return re.sub(r'[^a-z0-9]', '', str(key).lower())


#: Output field → the normalised key names that usually hold it, in order of preference.
_GUESS_KEYS = {
    'title': ('title', 'name', 'vulnerability', 'finding', 'issue', 'rulename', 'checkname', 'vulnerabilityname',
              'issuename', 'rule', 'alert', 'check', 'summary', 'message'),
    'severity': ('severity', 'level', 'risk', 'priority', 'impact', 'threat', 'riskrating', 'criticality'),
    'description': ('description', 'details', 'detail', 'message', 'desc', 'text', 'summary', 'synopsis'),
    'cve': ('cve', 'cveid', 'cves', 'vulnerabilityid', 'vulnid', 'advisory', 'advisoryid', 'identifier'),
    'cwe': ('cwe', 'cweid', 'cweids', 'cwes'),
    'component_name': ('pkgname', 'packagename', 'package', 'component', 'componentname', 'library', 'dependency',
                       'artifact', 'module'),
    'component_version': ('installedversion', 'version', 'pkgversion', 'packageversion', 'componentversion',
                          'currentversion', 'installed'),
    'file_path': ('file', 'filepath', 'filename', 'path', 'location', 'uri', 'url', 'target', 'resource'),
    'line': ('line', 'linenumber', 'startline', 'lineno', 'row'),
    'mitigation': ('fix', 'fixedversion', 'fixversion', 'solution', 'remediation', 'recommendation', 'resolution',
                   'fixedin', 'fixed'),
    'refs': ('references', 'refs', 'urls', 'links', 'reference', 'link'),
    'unique_id': ('id', 'uid', 'uuid', 'key', 'fingerprint', 'findingid', 'issueid', 'instanceid', 'alertid'),
    'cvssv3_score': ('cvss', 'cvssscore', 'cvssv3', 'score', 'basescore', 'cvssv3score'),
}
#: Nested objects whose keys count for these fields (`package.name`, `location.file`).
_NESTED_HINTS = {
    'component_name': ('package', 'pkg', 'component', 'dependency', 'library', 'artifact'),
    'component_version': ('package', 'pkg', 'component', 'dependency', 'library', 'artifact'),
    'ecosystem': ('package', 'pkg', 'component', 'dependency'),
    'file_path': ('location', 'position', 'source', 'physicallocation'),
    'line': ('location', 'position', 'source', 'region'),
    'cvssv3_score': ('cvss', 'cvssv3', 'metrics'),
}
_SEVERITY_SYNONYMS = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'info': 'Info',
                      'moderate': 'Medium', 'important': 'High', 'informational': 'Info', 'negligible': 'Low',
                      'unknown': 'Info', 'error': 'High', 'warning': 'Medium', 'note': 'Low', 'none': 'Info',
                      'severe': 'High', 'minor': 'Low', 'major': 'High', 'blocker': 'Critical'}
_FILE_LINE_RE = re.compile(r'^.+:\d+(?::\d+)?$')
_SCORE_KEYS = ('title', 'severity', 'unique_id', 'description', 'cve', 'cwe', 'file_path', 'component_name')


def _candidate_score(keys):
    normalised = {_norm_key(k) for k in keys}
    score = 0
    for field_name in _SCORE_KEYS:
        weight = 3 if field_name in ('title', 'severity') else 1
        if any(k in normalised for k in _GUESS_KEYS[field_name]):
            score += weight
    return score


def _pick_key(keys, wanted, taken):
    normalised = {_norm_key(k): k for k in keys}
    for name in wanted:
        key = normalised.get(name)
        if key is not None and key not in taken:
            return key
    return None


def _value_kind(items, key):
    """What the sample values at `key` look like: 'list', 'object', 'number', 'text', 'file_line' or None."""
    values = [item.get(key) for item in items if isinstance(item, dict) and item.get(key) not in (None, '')]
    if not values:
        return None
    if all(isinstance(v, list) for v in values):
        return 'list'
    if all(isinstance(v, dict) for v in values):
        return 'object'
    if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values):
        return 'number'
    texts = [str(v) for v in values]
    if sum(1 for t in texts if _FILE_LINE_RE.match(t)) * 2 >= len(texts):
        return 'file_line'
    return 'text'


def _guess_fields_json(items, parent_items):
    """{output field: spec} from the keys of `items` (dicts), one level into nested objects, and the parent's keys."""
    keys = []
    for item in items:
        for key in (item if isinstance(item, dict) else {}):
            if key not in keys:
                keys.append(key)
    fields, taken = {}, set()
    for field_name in ('title', 'severity', 'unique_id', 'description', 'cve', 'cwe', 'component_name',
                       'component_version', 'file_path', 'line', 'mitigation', 'refs', 'cvssv3_score'):
        key = _pick_key(keys, _GUESS_KEYS[field_name], taken)
        if key is None or _value_kind(items, key) == 'object':
            # One level deeper: package.name, location.file.
            for parent_key in keys:
                if _value_kind(items, parent_key) != 'object' or _norm_key(parent_key) not in _NESTED_HINTS.get(field_name, ()):
                    continue
                nested = [item.get(parent_key) for item in items if isinstance(item.get(parent_key), dict)]
                sub_keys = []
                for node in nested:
                    sub_keys.extend(k for k in node if k not in sub_keys)
                wanted = _GUESS_KEYS[field_name] + (('name',) if field_name == 'component_name' else ())
                sub = _pick_key(sub_keys, wanted, set())
                if sub is not None:
                    fields[field_name] = {'path': f'{parent_key}.{sub}', 'kind': _value_kind(nested, sub)}
                    break
            if field_name == 'ecosystem':
                pass
            continue
        taken.add(key)
        fields[field_name] = {'path': key, 'kind': _value_kind(items, key)}
    # Ecosystem lives under a package object only.
    for parent_key in keys:
        if _value_kind(items, parent_key) == 'object' and _norm_key(parent_key) in _NESTED_HINTS['ecosystem']:
            nested = [item.get(parent_key) for item in items if isinstance(item.get(parent_key), dict)]
            sub_keys = []
            for node in nested:
                sub_keys.extend(k for k in node if k not in sub_keys)
            sub = _pick_key(sub_keys, ('ecosystem', 'type', 'packagetype', 'language'), set())
            if sub is not None:
                fields['ecosystem'] = {'path': f'{parent_key}.{sub}', 'kind': 'text'}
    # The enclosing object may name the target the findings belong to.
    if 'file_path' not in fields and parent_items:
        parent_keys = []
        for item in parent_items:
            parent_keys.extend(k for k in (item if isinstance(item, dict) else {}) if k not in parent_keys)
        key = _pick_key(parent_keys, ('target', 'file', 'filepath', 'filename', 'path', 'uri', 'url', 'resource', 'name',
                                      'host'), set())
        if key is not None:
            fields['file_path'] = {'scope': 'ancestor', 'depth': 1, 'path': key, 'kind': 'text'}
    return fields


def _spec_for(field_name, found, fields):
    """A schema field spec from what the guess found (path and the kind of its values)."""
    kind = found.pop('kind', None)
    spec = dict(found)
    transforms = []
    if field_name == 'cve':
        if kind == 'list':
            transforms.append({'op': 'first'})
        transforms.append({'op': 'cve_id'})
    elif field_name == 'cwe':
        if kind == 'list':
            transforms.append({'op': 'first'})
        transforms.append({'op': 'cwe_number'})
    elif field_name == 'refs' and kind == 'list':
        transforms.append({'op': 'join', 'sep': '\n'})
    elif field_name == 'cvssv3_score':
        if kind in ('list', 'object'):
            return None
        transforms.append({'op': 'number'})
    elif field_name == 'line':
        transforms.append({'op': 'int'})
    elif field_name == 'file_path' and kind == 'file_line':
        transforms.append({'op': 'file_line', 'part': 'file'})
        if 'line' not in fields:
            fields['line'] = {**{k: v for k, v in spec.items()}, 'transforms': [{'op': 'file_line', 'part': 'line'}]}
    elif kind == 'list':
        transforms.append({'op': 'first'})
    if transforms:
        spec['transforms'] = transforms
    elif set(spec) == {'path'}:
        return spec['path']
    return spec


def _severity_table(items, spec):
    """Observed severity words that we know, mapped; the rest is left to the admin."""
    path = spec if isinstance(spec, str) else spec.get('path')
    if not path or not isinstance(spec, (str, dict)) or (isinstance(spec, dict) and spec.get('scope') == 'ancestor'):
        return {}
    mapping = {}
    for item in items:
        node = item
        for part in path.split('.'):
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, str) and node.strip():
            word = node.strip()
            canonical = _SEVERITY_SYNONYMS.get(word.lower())
            if canonical and word not in mapping:
                mapping[word] = canonical
        if len(mapping) >= schema.MAX_SEVERITY_MAPPING:
            break
    return mapping


def _dedup_for(fields):
    if 'unique_id' in fields:
        return ['unique_id_from_tool']
    if 'component_name' in fields and 'cve' in fields:
        return ['component_name'] + (['component_version'] if 'component_version' in fields else []) + ['cve']
    if 'file_path' in fields:
        return ['title', 'file_path'] + (['line'] if 'line' in fields else [])
    return ['title']


def _finish_doc(fmt, section_name, findings_path, fields, mapping, notes):
    fields = dict(fields)
    if 'title' not in fields:
        fields['title'] = {'const': 'Finding'}
        notes.append('No title-like key was found; set the title field by hand.')
    if 'severity' not in fields:
        fields['severity'] = {'const': 'Info'}
        notes.append('No severity-like key was found; set the severity field by hand.')
    section = {'name': section_name, 'scan_class': 'vulnerability', 'fields': fields,
               'severity': {'mapping': mapping, 'unknown': 'Info'}}
    if fmt != 'csv':
        section['findings_path'] = findings_path
    doc = {'schema_version': 2, 'file_format': fmt, 'sections': [section], 'dedup_fields': _dedup_for(fields)}
    problems = schema.validate(doc)
    if problems:
        # A guess the vocabulary refuses is not offered: fall back to the bare skeleton the admin fills in.
        notes.extend(f'{p.path}: {p.message}' for p in problems)
        bare = {'title': {'const': 'Finding'}, 'severity': {'const': 'Info'}}
        section = {'name': section_name, 'scan_class': 'vulnerability', 'fields': bare,
                   'severity': {'mapping': {}, 'unknown': 'Info'}}
        if fmt != 'csv':
            section['findings_path'] = findings_path
        doc = {'schema_version': 2, 'file_format': fmt, 'sections': [section], 'dedup_fields': ['title']}
    return doc


def _section_name_from(path):
    name = re.sub(r'\[\*\]$', '', path or '').rsplit('.', 1)[-1].rsplit('/', 1)[-1].strip("$['] ")
    name = re.sub(r'[^A-Za-z0-9 _.-]', '', name).lower()
    return name or 'findings'


def first_guess(content, fmt, filename):
    """(v2 document, notes): a valid definition guessed from key names alone. Nothing is sent anywhere."""
    from jsonpath_ng import parse as parse_jsonpath
    from services.parsers.universal_v2 import load_payload
    shape = structure(content, fmt, filename)
    payload = load_payload(fmt, content, filename)
    notes = []
    candidates = [a for a in shape.arrays if a.of_objects and a.count > 0]
    if fmt == 'json':
        scored = sorted(candidates, key=lambda a: (-_candidate_score(a.keys), -a.count, a.path))
        if not scored or _candidate_score(scored[0].keys) == 0:
            notes.append('No array of objects that looks like a list of findings was found; set the findings path by hand.')
            return _finish_doc(fmt, 'findings', '$', {}, {}, notes), notes
        best = scored[0]
        items = [m.value for m in parse_jsonpath(best.path).find(payload)][:STRUCTURE_SAMPLE_ITEMS]
        parent_path = best.path[:-3].rsplit('.', 1)[0] if best.path.count('[*]') > 1 else None
        parent_items = ([m.value for m in parse_jsonpath(parent_path + '[*]' if not parent_path.endswith('[*]') else parent_path).find(payload)]
                        if parent_path else [])
        found = _guess_fields_json(items, parent_items)
        fields = {}
        for name, spec in list(found.items()):
            built = _spec_for(name, spec, fields)
            if built is not None:
                fields[name] = built
        mapping = _severity_table(items, fields.get('severity', ''))
        others = [a for a in scored[1:] if _candidate_score(a.keys) >= 3]
        if others:
            notes.append('Other arrays that look like findings: ' + ', '.join(f'{a.path} ({a.count} items)' for a in others)
                         + '; add a section to read them.')
        return _finish_doc(fmt, _section_name_from(best.path), best.path, fields, mapping, notes), notes
    if fmt == 'xml':
        scored = sorted(candidates, key=lambda a: (-_candidate_score(a.keys), -a.count, a.path))
        if not scored or _candidate_score(scored[0].keys) == 0:
            notes.append('No repeated element that looks like a finding was found; set the findings path by hand.')
            return _finish_doc(fmt, 'findings', '.', {}, {}, notes), notes
        best = scored[0]
        elements = payload.findall(best.path)[:STRUCTURE_SAMPLE_ITEMS]
        # Attributes and children, one level deep (location/@url), as plain rows the JSON guess can read.
        items = []
        for element in elements:
            row = {f'@{a}': v for a, v in element.attrib.items()}
            for child in element:
                tag = _local(child.tag)
                if len(child) or child.attrib:
                    row[tag] = {**{f'@{a}': v for a, v in child.attrib.items()},
                                **{_local(g.tag): (g.text or '') for g in child}}
                else:
                    row[tag] = child.text or ''
            items.append(row)
        found = _guess_fields_json(items, [])
        fields = {}
        for name, spec in list(found.items()):
            if 'path' in spec:
                spec['path'] = spec['path'].replace('.', '/')
            built = _spec_for(name, spec, fields)
            if built is not None:
                fields[name] = built
        mapping = _severity_table(items, (fields.get('severity', '') if isinstance(fields.get('severity'), str)
                                          else dict(fields.get('severity') or {}, path=(fields.get('severity') or {}).get('path', '').replace('/', '.'))))
        return _finish_doc(fmt, _section_name_from(best.path), best.path, fields, mapping, notes), notes
    rows = payload[:STRUCTURE_SAMPLE_ITEMS]
    found = _guess_fields_json(rows, [])
    fields = {}
    for name, spec in list(found.items()):
        built = _spec_for(name, spec, fields)
        if built is not None:
            fields[name] = built
    mapping = _severity_table(rows, fields.get('severity', ''))
    return _finish_doc(fmt, 'rows', None, fields, mapping, notes), notes


# ---------------------------------------------------------------------------------------------------------------------
# v1 → v2
# ---------------------------------------------------------------------------------------------------------------------

def v1_to_v2(definition) -> dict:
    """A v1 row (its columns) as a one-section v2 document that reads the same fields. Decision K10 a."""
    fmt = str(getattr(definition, 'file_format', '') or 'json').lower()
    mappings = getattr(definition, 'field_mappings', None) or {}
    fields = {name: str(path) for name, path in mappings.items()
              if name in schema.OUTPUT_FIELDS and isinstance(path, str) and path.strip()}
    mapping = {str(word): value for word, value in (getattr(definition, 'severity_mapping', None) or {}).items()
               if value in SEVERITIES}
    if 'title' not in fields:
        fields['title'] = {'const': 'Universal Finding'}
    if 'severity' not in fields:
        fields['severity'] = {'const': 'Info'}
    wanted = [f for f in (getattr(definition, 'dedup_fields', None) or [])
              if f in schema.DEDUP_FIELDS_ALLOWED and schema.ATTRIBUTE_TO_OUTPUT.get(f, f) in fields]
    section = {'name': 'findings', 'scan_class': 'vulnerability', 'fields': fields,
               'severity': {'mapping': mapping, 'unknown': 'Info'}}
    if fmt != 'csv':
        section['findings_path'] = getattr(definition, 'findings_path', None) or ('$' if fmt == 'json' else '.')
    return {'schema_version': 2, 'file_format': fmt, 'sections': [section],
            'dedup_fields': wanted or _dedup_for(fields)}


# ---------------------------------------------------------------------------------------------------------------------
# Coded parser request (§6)
# ---------------------------------------------------------------------------------------------------------------------

#: The most a coded parser request may weigh (Markdown or JSON); the structure is cut first when it would be more.
REQUEST_MAX_BYTES = 128 * 1024
REQUEST_STRUCTURE_MAX_LINES = 400
REQUEST_NOTES_MAX_CHARS = 4000
REQUEST_REASONS = {
    'archive': 'The report is an archive (ZIP) with several documents',
    'computed_severity': 'Severity is computed from several fields',
    'lookup_table': 'Findings reference a separate lookup table',
    'other': 'Other',
}
#: A word kept in the request's list of unrecognised severity words: a short word, as severities are (rule 6 of the
#: skeleton). Anything else the column held is only counted.
_REQUEST_WORD_RE = re.compile(r'^[A-Za-z][A-Za-z -]{0,19}$')


def _redacted_text(text, redactor):
    """Rules 3 and 4 of the skeleton on free text (an administrator's notes, a dry-run message): token shapes, URLs,
    IP and e-mail addresses, internal hosts. Not cut: the text is the administrator's own, bounded by the form."""
    from services.ai_review_service import _redact_secrets
    text = _redact_secrets(str(text or ''))
    text = _URL_RE.sub(redactor._url, text)
    text = _EMAIL_RE.sub(lambda m: (redactor.counts.update(['emails']), '[EMAIL]')[1], text)
    text = _IPV4_RE.sub(redactor._ip, text)
    text = _IPV6_RE.sub(redactor._ip, text)
    text = _INTERNAL_HOST_RE.sub(redactor._internal, text)
    if redactor._own_re is not None:
        text = redactor._own_re.sub(redactor._internal, text)
    return text


def request_dry_run_summary(report, *, filename=None, redactor=None):
    """The numbers of a dry run, for a coded parser request: no preview, no identity value, only short words from the
    severity column (the rest counted), messages with the file name and addresses hidden."""
    report = report.to_dict() if hasattr(report, 'to_dict') else dict(report or {})
    redactor = redactor or Redactor()

    def message(text):
        text = str(text)
        if filename:
            text = text.replace(filename, 'sample')
        return _redacted_text(text, redactor)

    words = report.get('unrecognised_words') or {}
    kept = {w: c for w, c in words.items() if _REQUEST_WORD_RE.match(str(w))}
    uid = report.get('uid') or {}
    hashed = report.get('hash') or {}
    coverage = report.get('field_coverage') or {}
    return {
        'ok': bool(report.get('ok')),
        'summary': message(report.get('summary', '')),
        'total': report.get('total', 0),
        'section_counts': dict(report.get('section_counts') or {}),
        'field_coverage_pct': {name: c.get('pct', 0) for name, c in coverage.items() if c.get('filled')},
        'severity_counts': dict(report.get('severity_counts') or {}),
        'unrecognised_words': kept,
        'unrecognised_other': sum(c for w, c in words.items() if w not in kept),
        'uid': {'filled': uid.get('filled', 0), 'unique': uid.get('unique', 0),
                'collision_groups': len(uid.get('collisions') or []), 'collided_rows': uid.get('collided_rows', 0)},
        'hash': {'fields': list(hashed.get('fields') or []), 'unique': hashed.get('unique', 0),
                 'collision_groups': len(hashed.get('collisions') or [])},
        'errors': [message(e) for e in (report.get('errors') or [])[:10]],
        'warnings': [message(w) for w in (report.get('warnings') or [])[:10]],
        'notes': {message(k): v for k, v in (report.get('notes') or {}).items()},
    }


def _scan_type_slug(scanner):
    return re.sub(r'[^A-Za-z0-9 ._-]+', '', scanner or '').strip() or 'scanner'


def coded_request(*, scanner, version='', category='', reason='', notes='', structure=None, attempted_doc=None,
                  dry_run_report=None, requested_by='', filenames=(), sample_bytes=None, when=None,
                  internal_domain=None):
    """(markdown, data): a request for a coded parser (plan §6, PARSE-14 part 4).

    It holds the scanner's facts, the structure (keys, types and counts, never a value), the administrator's notes
    with addresses and token shapes hidden, the definition tried and its dry-run numbers (no preview, no identity
    value), and a draft row for the parser coverage board. The sample is never in it: not its content, not its name
    (only the extension and the size). At most REQUEST_MAX_BYTES; the structure is cut first.
    """
    when = when or _datetime.now(_timezone.utc)
    if internal_domain is None:
        internal_domain = _installation_domain()
    redactor = Redactor(internal_domain)
    names = [f for f in filenames if f]
    files = [{'extension': (f.rsplit('.', 1)[-1].lower()[:10] if '.' in f else ''),
              'bytes': sample_bytes if index == 0 else None} for index, f in enumerate(names)]
    report = (request_dry_run_summary(dry_run_report, filename=names[0] if names else None, redactor=redactor)
              if dry_run_report is not None else None)
    notes = _redacted_text(str(notes or '')[:REQUEST_NOTES_MAX_CHARS], redactor)
    doc_note = None
    if attempted_doc is not None:
        size = len(_json.dumps(attempted_doc, ensure_ascii=False).encode('utf-8'))
        if size > schema.MAX_DEFINITION_BYTES:
            doc_note = f'definition left out: {size} bytes, over the {schema.MAX_DEFINITION_BYTES}-byte limit'
            attempted_doc = None
    reason_text = REQUEST_REASONS.get(reason, reason or '')
    date = when.strftime('%Y-%m-%d')
    structure_lines = list(structure.lines) if structure is not None else None
    row = (f'| PARSE-NN | {_scan_type_slug(scanner)} (coded parser request {date}) | `{_scan_type_slug(scanner)}` | '
           f'{category or "-"} | planned |')

    def build(lines):
        data = {
            'kind': 'parser-request', 'version': 1,
            'scanner': scanner, 'scanner_version': version, 'category': category, 'reason': reason,
            'notes': notes, 'files': files, 'requested_by': requested_by,
            'requested_at': when.replace(microsecond=0).isoformat(),
            'structure': (dict(structure.to_dict(), lines=lines) if structure is not None else None),
            'definition': attempted_doc, 'definition_note': doc_note, 'dry_run': report,
            'board_row': row,
        }
        sample_line = ', '.join(f".{f['extension'] or '?'}" + (f", {f['bytes']} bytes" if f['bytes'] else '')
                                for f in files) or '-'
        md = [f'# Coded parser request: {scanner}', '',
              f'- Requested by: {requested_by or "-"}', f'- Requested at: {data["requested_at"]}',
              f'- Scanner version: {version or "-"}', f'- Category: {category or "-"}',
              f'- Sample: {sample_line} (not included in this request)',
              f'- Why a definition is not enough: {reason_text or "-"}', '']
        if notes:
            md += ['## What should be imported, and what identifies a finding', '', notes, '']
        if structure is not None:
            md += [f'## Report structure ({structure.format}; keys, types and counts only, no values)', '', '```',
                   *lines, '```', '']
        if attempted_doc is not None:
            md += ['## Definition tried', '', '```json', _json.dumps(attempted_doc, indent=2, ensure_ascii=False),
                   '```', '']
        elif doc_note:
            md += ['## Definition tried', '', doc_note, '']
        if report is not None:
            md += ['## Dry run of the definition tried (numbers only)', '', f'- {report["summary"]}',
                   f'- Findings per section: {report["section_counts"]}',
                   f'- Severity: {report["severity_counts"]}',
                   f'- Field coverage (%): {report["field_coverage_pct"]}',
                   f'- Unrecognised severity words: {report["unrecognised_words"]}'
                   + (f' (and {report["unrecognised_other"]} other values)' if report['unrecognised_other'] else ''),
                   f'- Identity: {report["uid"]["unique"]} distinct unique ids, {report["uid"]["collision_groups"]} '
                   f'colliding groups; hash on {report["hash"]["fields"]}: {report["hash"]["unique"]} distinct',
                   f'- Errors: {report["errors"] or "none"}', '']
        md += ['## Board row (draft for internal plan)', '', row, '',
               '## Next', '',
               'Open a PARSE row on the parser coverage board (the draft above; docs/custom-parsers.md has the '
               'template). The parser is written in code under the parser contract: registration and catalogue '
               'entry, a stable identity, SeverityWords, describe_report, synthetic fixtures (never the sample, '
               'never customer data) and the parser identity lock.', '']
        return '\n'.join(md), data

    lines = structure_lines or []
    if structure_lines is not None and len(lines) > REQUEST_STRUCTURE_MAX_LINES:
        lines = lines[:REQUEST_STRUCTURE_MAX_LINES] + [f'… {len(structure_lines) - REQUEST_STRUCTURE_MAX_LINES} more lines']
    kept_lines = min(len(structure_lines or []), REQUEST_STRUCTURE_MAX_LINES)
    markdown, data = build(lines)
    while structure_lines is not None and max(len(markdown.encode('utf-8')),
                                              len(_json.dumps(data, ensure_ascii=False).encode('utf-8'))) > REQUEST_MAX_BYTES:
        keep = max(1, len(lines) // 2)
        if keep >= kept_lines:
            break
        kept_lines = keep
        lines = structure_lines[:keep] + [f'… {len(structure_lines) - keep} more lines']
        markdown, data = build(lines)
    return markdown, data


# ---------------------------------------------------------------------------------------------------------------------
# The AI step's state (K2 b: no switch of its own; K3 b: admin only; K4 a: visible but off, with the reason)
# ---------------------------------------------------------------------------------------------------------------------

AI_REASONS = {
    'review_off': 'AI proposals are off because AI review is disabled.',
    'licence': 'AI proposals are off because the licence does not include AI review.',
    'no_provider': 'AI proposals are off because no AI provider is configured.',
    'cooldown': 'AI proposals are paused: every configured provider is in a quota cooldown.',
    'unavailable': 'AI proposals are off because the settings cannot be read.',
    'ready': 'AI proposals are available.',
}


def _cooldown_until():
    """The earliest end of a provider quota cooldown in force, or None."""
    from services import ai_review_service
    ends = [ai_review_service.get_quota_cooldown_until(p)
            for p in ('OPENROUTER', 'GOOGLE_AI_STUDIO', 'CUSTOM_OPENAI', ai_review_service.GATEWAY_COOLDOWN_PROVIDER)]
    ends = [e for e in ends if e is not None]
    return min(ends) if ends else None


def ai_step_state(role, settings=None):
    """None for anyone but an administrator (no card at all); otherwise {'available', 'reason_key', 'reason'} and,
    in a cooldown, 'until' (ISO time).

    K2 b: the step is offered when AI review is on and at least one provider is usable (`should_trigger_ai_review`,
    which also asks the licence); there is no switch of its own. K4 a: otherwise the card stays visible, off, with the
    reason. K3 b: administrators only.
    """
    if role != 'admin':
        return None
    if settings is None:
        return {'available': False, 'reason_key': 'unavailable', 'reason': AI_REASONS['unavailable']}
    from services.settings_service import parse_bool
    try:
        enabled = parse_bool(settings.get('AI_REVIEW_ENABLED'), False, key='AI_REVIEW_ENABLED')
    except Exception:  # noqa: BLE001 - an unreadable switch reads as off
        return {'available': False, 'reason_key': 'unavailable', 'reason': AI_REASONS['unavailable']}
    if not enabled:
        return {'available': False, 'reason_key': 'review_off', 'reason': AI_REASONS['review_off']}
    from services import ai_review_service
    try:
        if ai_review_service.should_trigger_ai_review():
            return {'available': True, 'reason_key': 'ready', 'reason': AI_REASONS['ready']}
        if not ai_review_service._licence_allows_ai_review():
            return {'available': False, 'reason_key': 'licence', 'reason': AI_REASONS['licence']}
        until = _cooldown_until()
    except Exception:  # noqa: BLE001 - a provider check that cannot answer reads as off
        return {'available': False, 'reason_key': 'unavailable', 'reason': AI_REASONS['unavailable']}
    if until is not None:
        return {'available': False, 'reason_key': 'cooldown', 'reason': AI_REASONS['cooldown'],
                'until': until.replace(microsecond=0).isoformat()}
    return {'available': False, 'reason_key': 'no_provider', 'reason': AI_REASONS['no_provider']}


# ---------------------------------------------------------------------------------------------------------------------
# Writes: activation, revisions, rollback, the identity-change block (K5 a)
# ---------------------------------------------------------------------------------------------------------------------

@dataclass
class ActivationResult:
    definition: object = None
    tool: object = None
    errors: list = field(default_factory=list)

    @property
    def ok(self):
        return not self.errors


@dataclass
class RevisionResult:
    ok: bool = False
    blocked: bool = False
    errors: list = field(default_factory=list)
    active_findings: int = 0
    changes: list = field(default_factory=list)
    revision: int = 0


def active_findings_count(session, definition) -> int:
    """Active findings imported through any scanner bound to `definition` (`_robust_active_filter`)."""
    from models.native import NativeFinding, NativeScanTool, NativeTest
    from services.findings_service import FindingsService
    tool_ids = [t.id for t in session.query(NativeScanTool).filter_by(parser_definition_id=definition.id).all()]
    if not tool_ids:
        return 0
    return (session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .filter(NativeTest.scan_tool_id.in_(tool_ids), FindingsService._robust_active_filter()).count())


def identity_changes(old, new) -> list:
    """What differs between two `identity_fields` results, as short sentences; empty means the identity is the same."""
    changes = []
    old, new = old or {}, new or {}
    if old.get('file_format') != new.get('file_format'):
        changes.append(f"file_format: {old.get('file_format')} → {new.get('file_format')}")
    if list(old.get('dedup_fields') or []) != list(new.get('dedup_fields') or []):
        changes.append(f"dedup_fields: {old.get('dedup_fields')} → {new.get('dedup_fields')}")
    old_sections = {s.get('name'): s for s in old.get('sections') or []}
    new_sections = {s.get('name'): s for s in new.get('sections') or []}
    for name in old_sections.keys() - new_sections.keys():
        changes.append(f"section '{name}' removed")
    for name in new_sections.keys() - old_sections.keys():
        changes.append(f"section '{name}' added")
    for name in old_sections.keys() & new_sections.keys():
        a, b = old_sections[name], new_sections[name]
        if a.get('findings_path') != b.get('findings_path'):
            changes.append(f"section '{name}': findings_path {a.get('findings_path')} → {b.get('findings_path')}")
        for field_name in sorted(set(a.get('fields') or {}) | set(b.get('fields') or {})):
            if (a.get('fields') or {}).get(field_name) != (b.get('fields') or {}).get(field_name):
                changes.append(f"section '{name}': identity field {field_name} changed")
    return changes


def _now():
    return _datetime.now(_timezone.utc).replace(tzinfo=None)


def _current_identity(session, definition):
    from models.native import NativeParserDefinitionRevision
    latest = (session.query(NativeParserDefinitionRevision).filter_by(definition_id=definition.id)
              .order_by(NativeParserDefinitionRevision.revision.desc()).first())
    if latest is not None:
        return latest.identity_fields
    doc = definition.definition if schema.is_v2(definition) else v1_to_v2(definition)
    return schema.identity_fields(doc)


def activate(session, *, name, doc, category, aliases=(), actor_email='', origin='manual', note=None,
             import_enabled=True, origin_model=None) -> ActivationResult:
    """Create a v2 definition, its revision 1, the scanner catalogue entry and the audit row, all staged on `session`;
    the caller commits. Errors leave the session clean (rolled back) and nothing written."""
    from models.native import NativeParserDefinition, NativeParserDefinitionRevision
    from services import scanner_catalog_service as catalog
    from utils.audit import log_action
    errors = [f'{p.path}: {p.message}' for p in schema.validate(doc)]
    name = (name or '').strip()
    if not name:
        errors.append('name: a parser name is required')
    elif len(name) > 200:
        errors.append('name: at most 200 characters')
    elif session.query(NativeParserDefinition).filter(NativeParserDefinition.name == name).first() is not None:
        errors.append(f"name: a custom parser named '{name}' already exists")
    if category not in catalog.CATEGORIES:
        errors.append(f"category: must be one of {', '.join(catalog.CATEGORIES)}")
    if errors:
        return ActivationResult(errors=errors)
    identity = schema.identity_fields(doc)
    definition = NativeParserDefinition(
        name=name, file_format=doc['file_format'], findings_path=(doc['sections'][0].get('findings_path') or None),
        field_mappings=None, severity_mapping=None, dedup_fields=list(doc['dedup_fields']), created_by=actor_email,
        schema_version=2, definition=doc, revision=1, origin=origin, updated_at=_now(), updated_by=actor_email)
    session.add(definition)
    try:
        session.flush()
        tool, catalog_errors = catalog.create_entry(session, name=name, parser_definition_id=definition.id,
                                                    category=category, aliases=list(aliases),
                                                    import_enabled=import_enabled)
        if catalog_errors:
            session.rollback()
            return ActivationResult(errors=list(catalog_errors))
        session.add(NativeParserDefinitionRevision(definition_id=definition.id, revision=1, snapshot=doc,
                                                   identity_fields=identity, created_by=actor_email, note=note,
                                                   created_at=_now(), origin_model=origin_model))
        log_action('parser_activate', target_type='parser_definition', target_id=definition.id,
                   detail=(f"Activated custom parser '{name}' (schema v2, revision 1, {len(doc['sections'])} section(s), "
                           f"format {doc['file_format']}, origin {origin}); scanner catalogue entry '{tool.name}' "
                           f"({category}, import {'enabled' if import_enabled else 'disabled'})"),
                   session=session, commit=False)
    except Exception:
        session.rollback()
        raise
    return ActivationResult(definition=definition, tool=tool)


def save_revision(session, definition, doc, *, actor_email='', origin='manual', note=None,
                  origin_model=None) -> RevisionResult:
    """A new revision of `definition` from `doc`, staged on `session` (the caller commits). Blocked (K5 a) when the
    identity changes while active findings exist; the block itself is audited."""
    from models.native import NativeParserDefinitionRevision
    from utils.audit import log_action
    errors = [f'{p.path}: {p.message}' for p in schema.validate(doc)]
    if errors:
        return RevisionResult(errors=errors)
    old_identity = _current_identity(session, definition)
    new_identity = schema.identity_fields(doc)
    changes = identity_changes(old_identity, new_identity)
    if changes:
        count = active_findings_count(session, definition)
        if count > 0:
            log_action('parser_revision_blocked', target_type='parser_definition', target_id=definition.id,
                       detail=(f"Refused a revision of custom parser '{definition.name}': the identity would change "
                               f"({'; '.join(changes)[:500]}) while {count} active finding(s) were imported with the "
                               f"current one"),
                       session=session, commit=False)
            return RevisionResult(blocked=True, active_findings=count, changes=changes)
    number = max(definition.revision or 1, max((r.revision for r in definition.revisions), default=0)) + 1
    definition.definition = doc
    definition.schema_version = 2
    definition.file_format = doc['file_format']
    definition.findings_path = doc['sections'][0].get('findings_path') or None
    definition.dedup_fields = list(doc['dedup_fields'])
    definition.revision = number
    definition.origin = origin
    definition.updated_at = _now()
    definition.updated_by = actor_email
    session.add(NativeParserDefinitionRevision(definition_id=definition.id, revision=number, snapshot=doc,
                                               identity_fields=new_identity, created_by=actor_email, note=note,
                                               created_at=_now(), origin_model=origin_model))
    log_action('parser_revision', target_type='parser_definition', target_id=definition.id,
               detail=(f"Saved revision {number} of custom parser '{definition.name}' (origin {origin}"
                       + (f", identity changed: {'; '.join(changes)[:300]}" if changes else '')
                       + (f"; note: {note[:200]}" if note else '') + ')'),
               session=session, commit=False)
    return RevisionResult(ok=True, revision=number, changes=changes)


def rollback(session, definition, revision_number, *, actor_email='') -> RevisionResult:
    """Activate the snapshot of an earlier revision as a new revision (same identity rule)."""
    from models.native import NativeParserDefinitionRevision
    row = session.query(NativeParserDefinitionRevision).filter_by(definition_id=definition.id,
                                                                  revision=revision_number).first()
    if row is None:
        return RevisionResult(errors=[f'revision {revision_number} does not exist'])
    return save_revision(session, definition, row.snapshot, actor_email=actor_email, origin='rollback',
                         note=f'Rollback to revision {revision_number}')


# =====================================================================================================================
# Part 3: the AI step. The skeleton (the only thing that leaves the server: shape, types and a few short codes),
# the proposal loop around `ai_review_service.raw_completion` (validate, dry run, at most MAX_REPAIR_ATTEMPTS calls),
# and its audit row. The prompt itself is `services/parser_builder_prompt.py`.
# =====================================================================================================================
import hashlib as _hashlib
import ipaddress as _ipaddress
import logging as _logging

_logger = _logging.getLogger(__name__)

SKELETON_MAX_BYTES = 24 * 1024
SKELETON_SAMPLES = 3
SKELETON_DEPTH = 6
#: The fallbacks when the skeleton is over SKELETON_MAX_BYTES (rule 7): fewer example values first, then less depth.
SKELETON_FALLBACK_SAMPLES = 1
SKELETON_FALLBACK_DEPTH = 4
#: Items of one array merged into its shape (plan §2: the first three).
SKELETON_ARRAY_ITEMS = 3
#: The longest example value kept verbatim (rule 6). Anything longer is a placeholder.
SKELETON_KEEP_WIDTH = 32
#: The longest key, attribute name or CSV header shown as it is (rule 8); a longer one is data, not a name.
SKELETON_KEY_WIDTH = 64

# Rule 1: a key that names a secret; not even its type and length are shown.
SECRET_KEY_RE = re.compile(
    r'(?i)(password|passwd|pass|pwd|secret|token|api[_-]?key|private[_-]?key|auth|cookie|session|credential)')
# Rule 2: a key that holds free text or code; only its length is shown.
TEXT_KEY_RE = re.compile(r'(?i)(snippet|code|source|evidence|request|response|body|payload|stack|trace)')
# The coded parser request (part 4) still hides addresses inside an administrator's notes with these.
_URL_RE = re.compile(r'(?i)\b([a-z][a-z0-9+.-]{1,15})://([^\s/?#"\'<>]+)([^\s"\'<>]*)')
_EMAIL_RE = re.compile(r'(?i)\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b')
_IPV4_RE = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
_IPV6_RE = re.compile(r'(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])')
INTERNAL_SUFFIXES = ('internal', 'local', 'corp', 'lan')
_INTERNAL_HOST_RE = re.compile(
    r'(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:' + '|'.join(INTERNAL_SUFFIXES) + r')\b')

# Rule 3 (review 086 P1-P5): the skeleton is safe by construction, not by a list of secret shapes. An example value is
# kept verbatim only under a key that names an enumeration the builder needs (EXAMPLE_KEY_SUFFIXES, compared with the
# key lower-cased and without separators) and only when its shape is a short code (`_keepable`). Every other value
# becomes its type: `<string len=N>`, `<int>`, `<float>`, `<url>`, `<path>`, `<path:line>`, `<email>`, `<ip>`,
# `<host>`, `<date>`, `<uuid>`. A secret, wherever it sits, is a value, so it is never sent.
EXAMPLE_KEY_SUFFIXES = (
    'severity', 'sev', 'level', 'risk', 'riskcode', 'riskdesc', 'priority', 'impact', 'likelihood', 'confidence',
    'certainty', 'precision', 'status', 'state', 'type', 'kind', 'class', 'category', 'ruleid', 'checkid', 'testid',
    'pluginid', 'issueid', 'cwe', 'cweid', 'cwes', 'cve', 'cveid', 'cves', 'vulnerabilityid', 'cvss', 'cvssscore',
    'cvssv2', 'cvssv3', 'cvssv31', 'basescore', 'score', 'rating',
)
_KEEP_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._:+()-]*$')
_SCHEME_RE = re.compile(r'(?i)^[a-z][a-z0-9+.-]{1,15}://')
_WHOLE_EMAIL_RE = re.compile(r'(?i)^[^\s@]+@[^\s@]+\.[a-z]{2,}$')
_UUID_RE = re.compile(r'(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
_DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$')
_PATH_START_RE = re.compile(r'^(?:[A-Za-z]:[\\/]|\\\\|~[\\/]?|\.{1,2}[\\/]|/)')
_LINE_SUFFIX_RE = re.compile(r':\d+(?::\d+)?$')
_HOST_SHAPE_RE = re.compile(r'(?i)^(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z]{2,24}\.?(?::\d{1,5})?$')


def _ip_shape(text):
    candidate = text.strip('[]')
    if '/' in candidate:
        candidate = candidate.split('/', 1)[0]
    try:
        _ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    host, sep, port = text.rpartition(':')
    if sep and port.isdigit() and host.count(':') == 0:
        try:
            _ipaddress.ip_address(host)
            return True
        except ValueError:
            return False
    return False


def address_kind(text):
    """The placeholder kind of a string that is an address or a name of something outside the report's structure
    (`url`, `email`, `ip`, `uuid`, `date`, `path`, `path:line`, `host`), or None."""
    text = text.strip()
    if not text:
        return None
    if _SCHEME_RE.match(text):
        return 'url'
    if _WHOLE_EMAIL_RE.match(text) or _EMAIL_RE.search(text):
        return 'email'
    if _ip_shape(text):
        return 'ip'
    if _UUID_RE.match(text):
        return 'uuid'
    if _DATE_RE.match(text):
        return 'date'
    if _PATH_START_RE.match(text) or ('/' in text or '\\' in text) and not re.search(r'\s', text):
        return 'path:line' if _LINE_SUFFIX_RE.search(text) else 'path'
    if _HOST_SHAPE_RE.match(text) and not any(len(label) >= 12 and re.search(r'[a-z]', label)
                                              and re.search(r'[A-Z]', label) for label in text.split('.')):
        return 'host'
    if '://' in text or '@' in text:
        return 'url' if '://' in text else 'email'
    return None


def _example_key(key):
    norm = re.sub(r'[^a-z0-9]', '', str(key or '').lower())
    return bool(norm) and norm.endswith(EXAMPLE_KEY_SUFFIXES)


def _keepable(text):
    """A value short and plain enough to be a code (`HIGH`, `CWE-79`, `B105`, `9.8`): no address, path, host or
    long token. Under an example key only."""
    if not text or len(text) > SKELETON_KEEP_WIDTH or not _KEEP_RE.match(text):
        return False
    if address_kind(text) is not None:
        return False
    for token in text.split():
        if len(token) >= 20:
            return False
        if (len(token) >= 12 and re.search(r'[a-z]', token) and re.search(r'[A-Z]', token)
                and re.search(r'\d', token)):
            return False
    return True


def _installation_domain():
    """The registrable part of the dashboard's own host (`dashboard.example.com` → `example.com`): its subdomains are
    this organisation's hosts, and rule 4 hides them like the fixed internal suffixes. None when unknown."""
    try:
        from urllib.parse import urlparse
        from services.settings_service import get_dashboard_url
        host = (urlparse(get_dashboard_url() or '').hostname or '').lower()
    except Exception:  # noqa: BLE001 - outside a request or without settings: only the fixed suffixes apply
        return None
    labels = [label for label in host.split('.') if label]
    if len(labels) < 2 or all(label.isdigit() for label in labels):
        return None
    return '.'.join(labels[-2:])


_COUNT_OF_KIND = {'url': 'urls', 'email': 'emails', 'ip': 'ip_addresses', 'host': 'hosts', 'path': 'paths',
                  'path:line': 'paths', 'date': 'dates', 'uuid': 'ids'}


class Redactor:
    """The redaction rules of plan §2, applied to one sample value at a time. Keeps the counts the wizard and the
    audit row show. `_url`, `_ip` and `_internal` serve the coded parser request's notes (part 4) only."""

    def __init__(self, internal_domain=None):
        self.counts = Counter()
        self.hosts = {}
        domain = (internal_domain or '').strip('.').lower()
        self._own_re = (re.compile(r'(?i)\b(?:[a-z0-9-]+\.)*' + re.escape(domain) + r'\b') if domain else None)

    def _host(self, host):
        key = host.lower()
        if key not in self.hosts:
            self.hosts[key] = len(self.hosts) + 1
        return f'[HOST-{self.hosts[key]}]'

    def _url(self, match):
        self.counts['urls'] += 1
        scheme = match.group(1).lower()
        whole = match.group(2) + (match.group(3) or '')
        whole = whole.rsplit('@', 1)[-1]                             # user:password@ never survives, `/` in it or not
        host, _, rest = whole.partition('/')
        host = re.split(r'[?#]', host, maxsplit=1)[0]
        host = re.sub(r':\d+$', '', host)
        first = next((part for part in rest.split('?', 1)[0].split('#', 1)[0].split('/') if part), '')
        return f'{scheme}://{self._host(host)}' + (f'/{first[:24]}/…' if first else '')

    def _ip(self, match):
        text = match.group(0)
        try:
            _ipaddress.ip_address(text)
        except ValueError:
            return text
        self.counts['ip_addresses'] += 1
        return '[IP]'

    def _internal(self, match):
        self.counts['hosts'] += 1
        return self._host(match.group(0))

    def key(self, key):
        """How a key, an XML attribute name or a CSV header is shown (rule 8): as it is, or, when it is data (a path,
        an address, an e-mail, a host, a long name), as `<path>`, `<url>`, `<email>`, `<ip>`, `<host>` or
        `<key len=N>`. Returns (text, replaced)."""
        text = str(key)
        kind = address_kind(text)
        if kind is not None:
            self.counts['keys'] += 1
            return f'<{kind.split(":")[0]}>', True
        if len(text) > SKELETON_KEY_WIDTH or any(ord(ch) < 32 for ch in text):
            self.counts['keys'] += 1
            return f'<key len={len(text)}>', True
        return text, False

    def value(self, key, raw):
        """The example of `raw` (found under `key`) that may be shown and sent: the value itself only under an
        example key and in a code's shape, else its placeholder."""
        key = str(key or '')
        if SECRET_KEY_RE.search(key):                                  # 1
            self.counts['secret_keys'] += 1
            return '<redacted>'
        if isinstance(raw, bool) or raw is None:                      # carries no report data
            return json_scalar(raw)
        keep = _example_key(key)
        if isinstance(raw, (int, float)):
            if keep:
                self.counts['kept'] += 1
                return json_scalar(raw)
            self.counts['numbers'] += 1
            return '<int>' if isinstance(raw, int) else '<float>'
        text = str(raw)
        if text == '':
            return json_scalar(text)
        if TEXT_KEY_RE.search(key):                                    # 2
            self.counts['text_values'] += 1
            return f'<text len={len(text)}>'
        if keep and _keepable(text):                                   # 3
            self.counts['kept'] += 1
            return json_scalar(text)
        kind = address_kind(text)
        if kind is not None:
            self.counts[_COUNT_OF_KIND[kind]] += 1
            return f'<{kind}>'
        self.counts['strings'] += 1
        return f'<string len={len(text)}>'


def json_scalar(value):
    return _json.dumps(value, ensure_ascii=False)


@dataclass
class Skeleton:
    format: str
    text: str = ''
    bytes: int = 0
    samples: int = SKELETON_SAMPLES
    depth: int = SKELETON_DEPTH
    counts: dict = field(default_factory=dict)
    hosts: int = 0
    steps: list = field(default_factory=list)
    too_large: bool = False

    def to_dict(self):
        return asdict(self)

    @property
    def hidden(self):
        """How many values and keys were replaced, all rules together (examples kept verbatim are not counted)."""
        return sum(v for k, v in self.counts.items() if k != 'kept')

    @property
    def replaced_values(self):
        """How many example values were replaced by their type (rules 1-3), keys not included."""
        return sum(v for k, v in self.counts.items() if k not in ('kept', 'keys'))


class _SkeletonWriter:
    def __init__(self, redactor, samples, depth):
        self.redactor, self.samples, self.depth = redactor, samples, depth
        self.lines, self.keys = [], 0

    def _examples(self, key, values):
        shown = []
        for value in values:
            example = self.redactor.value(key, value)
            if example is not None and example not in shown:
                shown.append(example)
            if len(shown) >= self.samples or example == '<redacted>':
                break
        return shown

    def json(self, values, key, indent, depth, shown_key=None):
        """One line (or block) for the values found under `key` across the merged items. `shown_key` replaces the
        quoted key on the line when the key itself is data (rule 8)."""
        objects = [v for v in values if isinstance(v, dict)]
        arrays = [v for v in values if isinstance(v, list)]
        scalars = [v for v in values if not isinstance(v, (dict, list))]
        if shown_key is not None:
            label = f'{indent}{shown_key}: '
        else:
            label = f'{indent}{json_scalar(key)}: ' if key is not None else indent
        if self.keys >= STRUCTURE_MAX_KEYS:
            return
        self.keys += 1
        if objects:
            if depth >= self.depth:
                self.lines.append(label + '{…}')
            else:
                self.lines.append(label + '{')
                self._object(objects, indent + '  ', depth + 1)
                self.lines.append(indent + '}')
        if arrays:
            count = sum(len(a) for a in arrays)
            items = [item for a in arrays for item in a[:SKELETON_ARRAY_ITEMS]]
            inner = [i for i in items if isinstance(i, dict)]
            if inner:
                if depth >= self.depth:
                    self.lines.append(f'{label}[object ×{count}] {{…}}')
                else:
                    self.lines.append(f'{label}[object ×{count}] {{')
                    self._object(inner, indent + '  ', depth + 1)
                    self.lines.append(indent + '}')
            else:
                kinds = sorted({_scalar_type(i) for i in items}) or ['empty']
                examples = self._examples(key, [i for i in items if not isinstance(i, (dict, list))])
                self.lines.append(f'{label}[{"|".join(kinds)} ×{count}]'
                                  + (f' e.g. {", ".join(examples)}' if examples else ''))
        if scalars:
            kinds = sorted({_scalar_type(v) for v in scalars})
            examples = self._examples(key, scalars)
            self.lines.append(label + '|'.join(kinds) + (f' e.g. {", ".join(examples)}' if examples else ''))

    def _object(self, objects, indent, depth):
        keys = []
        for obj in objects:
            keys.extend(k for k in obj if k not in keys)
        # Rule 8: keys that are data (a map keyed by file path or e-mail address) are merged into one line per kind,
        # with their count, and never shown.
        entries, data_keys = [], {}
        for key in keys:
            shown, replaced = self.redactor.key(key)
            if replaced:
                if shown not in data_keys:
                    data_keys[shown] = []
                    entries.append((shown, None))
                data_keys[shown].append(key)
            else:
                entries.append((None, key))
        for index, (shown, key) in enumerate(entries):
            if self.keys >= STRUCTURE_MAX_KEYS:
                self.lines.append(f'{indent}… {len(entries) - index} more keys')
                return
            if shown is None:
                self.json([obj[key] for obj in objects if key in obj], key, indent, depth)
            else:
                group = data_keys[shown]
                self.json([obj[k] for obj in objects for k in group if k in obj], shown, indent, depth,
                          shown_key=f'{shown} ×{len(group)}')

    def xml(self, elements, indent, depth):
        tag = _local(elements[0].tag)
        shown_tag, _ = self.redactor.key(tag)
        self.keys += 1
        count = len(elements)
        attrs = []
        for element in elements:
            attrs.extend(a for a in element.attrib if a not in attrs)
        self.lines.append(f'{indent}<{shown_tag} ×{count}>' if shown_tag == tag else f'{indent}{shown_tag} ×{count}')
        for attr in attrs:
            shown_attr, replaced = self.redactor.key(_local(attr))
            examples = self._examples(shown_attr if replaced else attr,
                                      [e.attrib[attr] for e in elements if attr in e.attrib])
            self.lines.append(f'{indent}  @{shown_attr}' + (f' e.g. {", ".join(examples)}' if examples else ''))
        texts = [(e.text or '').strip() for e in elements if (e.text or '').strip()]
        if texts:
            examples = self._examples(shown_tag, texts)
            self.lines.append(f'{indent}  text' + (f' e.g. {", ".join(examples)}' if examples else ''))
        groups = {}
        for element in elements:
            for child in element:
                groups.setdefault(_local(child.tag), []).append(child)
        for child_tag, children in groups.items():
            if self.keys >= STRUCTURE_MAX_KEYS:
                self.lines.append(f'{indent}  … more elements')
                return
            if depth >= self.depth:
                shown_child, replaced = self.redactor.key(child_tag)
                self.lines.append(f'{indent}  {shown_child} ×{len(children)} …' if replaced
                                  else f'{indent}  <{child_tag} ×{len(children)}> …')
                continue
            self.xml(children, indent + '  ', depth + 1)


def _render_skeleton(payload, fmt, samples, depth, redactor):
    writer = _SkeletonWriter(redactor, samples, depth)
    if fmt == 'json':
        if isinstance(payload, dict):
            writer.lines.append('{')
            writer._object([payload], '  ', 1)
            writer.lines.append('}')
        else:
            writer.json([payload], None, '', 1)
    elif fmt == 'xml':
        writer.xml([payload], '', 1)
    else:
        rows = payload
        headers = list(rows[0].keys()) if rows else []
        writer.lines.append(f'rows: {len(rows)}')
        for header in headers[:STRUCTURE_MAX_KEYS]:
            shown, replaced = redactor.key(header)
            examples = writer._examples(shown if replaced else header,
                                        [r.get(header) for r in rows[:SKELETON_ARRAY_ITEMS]
                                         if r.get(header) not in (None, '')])
            writer.lines.append(f'column {shown if replaced else json_scalar(header)}'
                                + (f' e.g. {", ".join(examples)}' if examples else ''))
        if len(headers) > STRUCTURE_MAX_KEYS:
            writer.lines.append(f'… {len(headers) - STRUCTURE_MAX_KEYS} more columns')
    return '\n'.join(writer.lines)


def skeleton(content, fmt, filename='sample', *, internal_domain=None) -> Skeleton:
    """What the AI step sends about `content`: its shape plus at most three example values per key (plan §2, rules
    1-8). Never the file. An example is the value itself only under an example key and in a code's shape; every other
    value is its type (`<string len=N>`, `<int>`, `<url>`, `<path>` ...), so nothing depends on recognising a secret.
    `ParseError` when the sample cannot be read under `fmt`. `internal_domain` is accepted for older callers and no
    longer needed: every host is a placeholder.

    Rule 7: over SKELETON_MAX_BYTES the examples drop to one per key, then the depth to four; still over, the skeleton
    is `too_large` and the AI step is off for this sample (the manual path stays).
    """
    from services.parsers.universal_v2 import load_payload
    payload = load_payload(fmt, content, filename)
    steps = []
    for samples, depth in ((SKELETON_SAMPLES, SKELETON_DEPTH), (SKELETON_FALLBACK_SAMPLES, SKELETON_DEPTH),
                           (SKELETON_FALLBACK_SAMPLES, SKELETON_FALLBACK_DEPTH)):
        redactor = Redactor()
        text = _render_skeleton(payload, fmt, samples, depth, redactor)
        size = len(text.encode('utf-8'))
        if size <= SKELETON_MAX_BYTES:
            return Skeleton(format=fmt, text=text, bytes=size, samples=samples, depth=depth,
                            counts=dict(redactor.counts), hosts=redactor.counts['hosts'], steps=steps)
        steps.append(f'{size} bytes with {samples} example(s) per key and depth {depth}')
    return Skeleton(format=fmt, text='', bytes=size, samples=samples, depth=depth, counts=dict(redactor.counts),
                    hosts=redactor.counts['hosts'], steps=steps, too_large=True)


#: Model calls per proposal: the first one and at most two repairs (plan §3, `MAX_REPAIR_ATTEMPTS`).
MAX_REPAIR_ATTEMPTS = 3
#: The output limit asked of the provider: a definition with several sections fits well within it.
PROPOSAL_MAX_TOKENS = 6000
#: A dry run whose title coverage is below this is sent back to the model as a problem.
MIN_TITLE_COVERAGE_PCT = 50

#: Outcomes of a proposal, as the audit row and the page name them.
PROPOSAL_OUTCOMES = ('valid', 'invalid', 'no_definition', 'provider_failed', 'budget', 'too_large', 'unreadable')


@dataclass
class Proposal:
    outcome: str
    doc: dict = None
    notes: str = ''
    #: What is still wrong with `doc` (validation and dry-run problems), for the person.
    problems: list = field(default_factory=list)
    attempts: int = 0
    #: Answers refused for containing code, and answers that were not JSON, across the attempts.
    refused_code: int = 0
    not_json: int = 0
    model: str = None
    skeleton: Skeleton = None
    report: DryRunReport = None

    @property
    def ok(self):
        return self.outcome == 'valid'


def _editable(doc):
    """Whether the wizard's editor can open `doc`: the outline the editor walks, before any vocabulary check."""
    sections = doc.get('sections') if isinstance(doc, dict) else None
    return (isinstance(sections, list) and 0 < len(sections) <= schema.MAX_SECTIONS
            and all(isinstance(s, dict) and isinstance(s.get('fields'), dict) for s in sections))


def _provider_of(model):
    return (model or '').split(':', 1)[0] or None


def _run_problems(doc, content, filename, scanner):
    """(problems, report): validation messages, then the dry run's numbers as problems (never its values)."""
    problems = _problems(doc)
    if problems:
        return problems, None
    report = dry_run(doc, content, filename, scanner=scanner)
    if not report.ok:
        # The dry run's own errors may quote the sample (a ParseError names what it could not read): the model gets
        # the fact, not the text.
        return ['the definition could not be run over the report (it does not fit the file format or the paths)'], report
    if report.total == 0:
        return ['the definition read 0 findings from the report; check findings_path'], report
    title = report.field_coverage.get('title', {}).get('pct', 0)
    if title < MIN_TITLE_COVERAGE_PCT:
        return [f'title is empty on {100 - title}% of the {report.total} findings; read it from a key every finding '
                f'has, or add a default transform'], report
    return [], report


def propose(content, fmt, filename, *, scanner='custom', complete=None, sk=None) -> Proposal:
    """Ask the configured AI provider for a definition of `content` and check what comes back (plan §2–3).

    Only the skeleton leaves the server. Each answer is read (`parser_builder_prompt.read_reply`: JSON only, no code),
    validated and dry-run in memory; a problem goes back to the model with the same skeleton, at most
    MAX_REPAIR_ATTEMPTS calls in all. The last usable definition is returned even when problems remain (the person
    edits it); an answer with code or without JSON never is. `complete` is `ai_review_service.raw_completion`.
    """
    from services import parser_builder_prompt as prompts
    from services.parsers import ParseError
    if complete is None:
        from services.ai_review_service import raw_completion as complete
    if sk is None:
        try:
            sk = skeleton(content, fmt, filename)
        except ParseError:
            return Proposal(outcome='unreadable')
    if sk.too_large:
        return Proposal(outcome='too_large', skeleton=sk)
    prompt = prompts.build_prompt(sk)
    best = Proposal(outcome='no_definition', skeleton=sk)
    for attempt in range(1, MAX_REPAIR_ATTEMPTS + 1):
        answer = complete(prompt, max_tokens=PROPOSAL_MAX_TOKENS)
        text, model = answer
        best.attempts = attempt
        if text is None:
            if best.doc is None:
                best.outcome = 'budget' if getattr(answer, 'budget_refused', False) else 'provider_failed'
            break
        best.model = model
        reply = prompts.read_reply(text)
        if reply.problem == 'code':
            best.refused_code += 1
            problems = ['the answer contained program code or template syntax; reply with the JSON object only']
            previous = best.doc
        elif reply.problem in ('not_json', 'no_definition'):
            best.not_json += 1
            problems = ['the answer was not a JSON object with a "definition" object']
            previous = best.doc
        elif not _editable(reply.doc):
            best.not_json += 1
            problems = ['the definition must be an object with a "sections" list whose items each have a "fields" '
                        'object']
            previous = best.doc
        else:
            problems, report = _run_problems(reply.doc, content, filename, scanner)
            best.doc, best.notes, best.report, best.problems = reply.doc, reply.notes, report, problems
            best.outcome = 'invalid' if problems else 'valid'
            previous = reply.doc
            if not problems:
                break
        if attempt < MAX_REPAIR_ATTEMPTS:
            prompt = prompts.build_repair_prompt(sk, previous, problems)
    return best


def audit_proposal(proposal, *, content, definition_id=None):
    """The `parser_ai_proposal` audit row (plan §2): hashes, sizes, redaction counts, provider, model, attempts,
    outcome and the first problems. Never the sample, the skeleton's values or the prompt. Best-effort (no decision
    rides on it; a failure is recorded by `log_action` itself)."""
    from utils.audit import log_action
    sk = proposal.skeleton
    detail = {
        'sample_sha256': _hashlib.sha256(bytes(content or b'')).hexdigest(),
        'sample_bytes': len(content or b''),
        'skeleton_bytes': sk.bytes if sk else 0,
        'redaction_counts': dict(sk.counts) if sk else {},
        'provider': _provider_of(proposal.model),
        'model': proposal.model,
        'attempt': proposal.attempts,
        'outcome': proposal.outcome,
        'refused_code': proposal.refused_code,
        'not_json': proposal.not_json,
        'errors': [str(p)[:200] for p in proposal.problems[:5]],
    }
    log_action('parser_ai_proposal', target_type='parser_definition',
               target_id=str(definition_id) if definition_id else None,
               detail=_json.dumps(detail, ensure_ascii=False, sort_keys=True))
    return detail


# Review 086 P6: the revision's origin `ai`/`ai_edited` and the model name are the server's, never the form's. The
# proposal route signs (user, model, definition hash); activation accepts `ai` only with a token that verifies for the
# same user, and `ai` only while the definition is byte for byte the proposed one (canonical JSON), else `ai_edited`.
ORIGIN_TOKEN_SALT = 'parser-builder-ai-origin'
ORIGIN_TOKEN_MAX_AGE = 24 * 3600


def _doc_digest(doc):
    return _hashlib.sha256(_json.dumps(doc, sort_keys=True, separators=(',', ':'),
                                       ensure_ascii=False).encode('utf-8')).hexdigest()


def _origin_serializer():
    from flask import current_app
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer(current_app.secret_key, salt=ORIGIN_TOKEN_SALT)


def origin_token(doc, model, user_id):
    """The signed record of what the AI step proposed, handed to the page with the proposal."""
    if not isinstance(doc, dict) or not model:
        return None
    return _origin_serializer().dumps({'u': user_id, 'm': str(model)[:200], 'd': _doc_digest(doc)})


def origin_from_token(token, doc, user_id):
    """(origin, model) for the revision: ('ai' | 'ai_edited', model) from a token that verifies for `user_id`,
    ('manual', None) otherwise."""
    from itsdangerous import BadData
    if not token:
        return 'manual', None
    try:
        data = _origin_serializer().loads(str(token), max_age=ORIGIN_TOKEN_MAX_AGE)
    except BadData:
        return 'manual', None
    if not isinstance(data, dict) or data.get('u') != user_id or not data.get('m'):
        return 'manual', None
    return ('ai' if data.get('d') == _doc_digest(doc) else 'ai_edited'), str(data['m'])[:200]
