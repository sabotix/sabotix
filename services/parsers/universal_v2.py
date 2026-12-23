"""The interpreter of custom-parser definitions, schema v2 (PARSE-14 part 1).

`UniversalParser` hands a row with `schema_version == 2` to `run_definition`; a v1 row never comes here, so the v1
reading in `universal.py` stays byte for byte what it was. The vocabulary the interpreter reads is
`services/parser_definition_schema.py`; a document is checked against it before a byte of the report is read, and
nothing in a document is executed: every transform is a function in `_TRANSFORMS` with its parameters already
validated.

Reading:
- JSON through `jsonpath_ng` (basic grammar, no filters); the finding's enclosing objects (`ancestor`, lists skipped)
  come from the match's context chain.
- XML through `defusedxml` as the v1 reader does (the whole document; the parser builder caps a sample at
  `parser_builder_service.PARSER_SAMPLE_MAX_BYTES`, the import at `SCAN_IMPORT_MAX_BYTES`), with a parent map for
  `ancestor`. Field paths are ElementTree XPath; `@attr` and `x/y/@attr` read attributes.
- CSV through `csv.DictReader`; a field path is a column header.

What a run reports besides its findings (`V2Run`): per-section counts, how many findings had each output field filled,
notes about values the mapping could not use (a list left at the end of a pipeline, a matched value that is not an
object) and the severity words no table recognised (`SeverityWords`, so PARSE-06's import counters see them too).
"""
import csv
import io
import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import defusedxml.ElementTree as ET
from jsonpath_ng import parse as parse_jsonpath

from services import parser_definition_schema as schema
from services.advisory_identity import normalize_ghsa_id
from services.parsers import ParseError
from services.parsers.base import CVSS_SCORE_RANGE, ParsedFinding, without_bom, _CLASS_TAGS
from services.parsers.fields import CVE_ID
from services.parsers.sast_common import cwe_number
from services.parsers.severity_words import SEVERITIES, SeverityWords, severity_from_cvss

logger = logging.getLogger(__name__)

TITLE_FALLBACK = 'Universal Finding'
BASE_TAG = 'universal-parser'
_CLASS_TAG = dict(_CLASS_TAGS)
# The line is bounded: `int()` raises ValueError past 4300 digits, and a longer number is not a line (PARSE-DIGITS).
_FILE_LINE_RE = re.compile(r'^(.*?):(\d{1,9})(?::\d+)?$', re.S)
_HOST_PORT_RE = re.compile(r'^([^/:\s]+):\d+(?:/.*)?$')
#: The largest value of a PostgreSQL `integer` column (`NativeFinding.line`).
INTEGER_MAX = 2147483647
_SEVERITY_BY_LOWER ={word.lower(): word for word in SEVERITIES}


@dataclass
class V2Run:
    findings: list = field(default_factory=list)
    #: The section each finding came from, parallel to `findings`.
    sections: list = field(default_factory=list)
    section_counts: dict = field(default_factory=dict)
    filled: Counter = field(default_factory=Counter)
    notes: Counter = field(default_factory=Counter)
    unrecognised: Counter = field(default_factory=Counter)


class _Item:
    __slots__ = ('value', 'ancestors')

    def __init__(self, value, ancestors):
        self.value = value
        self.ancestors = ancestors


# ---------------------------------------------------------------------------
# Payload
# ---------------------------------------------------------------------------

def load_payload(fmt, content, filename):
    """The parsed report for `fmt`: JSON data, an XML root element or a list of CSV rows. `ParseError` otherwise."""
    if isinstance(content, (bytes, bytearray)):
        raw = without_bom(bytes(content))
        text = raw.decode('utf-8', errors='replace')
    else:
        text = without_bom(content or '')
        raw = text.encode('utf-8')
    if not text.strip():
        raise ParseError(f'{filename}: report is empty')
    if fmt == 'json':
        try:
            return json.loads(text)
        except ValueError as exc:
            raise ParseError(f'{filename}: not valid JSON') from exc
    if fmt == 'xml':
        try:
            return ET.fromstring(raw)
        except Exception as exc:  # noqa: BLE001 - malformed, refused (entities, DTD) or undecodable XML
            raise ParseError(f'{filename}: not valid XML ({type(exc).__name__})') from exc
    if fmt == 'csv':
        try:
            return list(csv.DictReader(io.StringIO(text)))
        except csv.Error as exc:
            raise ParseError(f'{filename}: not valid CSV ({exc})') from exc
    raise ParseError(f'{filename}: unsupported custom parser format: {fmt}')


# ---------------------------------------------------------------------------
# Items per section
# ---------------------------------------------------------------------------

def _json_ancestors(match):
    ancestors, context = [], match.context
    while context is not None:
        if isinstance(context.value, dict):
            ancestors.append(context.value)
        context = context.context
    return ancestors


def _json_items(data, section, run):
    expr = parse_jsonpath(section['findings_path'])
    items, skipped = [], 0
    for match in expr.find(data):
        ancestors = _json_ancestors(match)
        values = match.value if isinstance(match.value, list) else [match.value]
        for value in values:
            if isinstance(value, dict):
                items.append(_Item(value, ancestors))
            else:
                skipped += 1
    if skipped:
        run.notes[f"section '{section['name']}': matched values that are not an object were skipped"] += skipped
    return items


def _xml_items(root, section, parents):
    path = section.get('findings_path') or '.'
    items = []
    for element in root.findall(path):
        ancestors, parent = [], parents.get(element)
        while parent is not None:
            ancestors.append(parent)
            parent = parents.get(parent)
        items.append(_Item(element, ancestors))
    return items


# ---------------------------------------------------------------------------
# Reading one path on one node
# ---------------------------------------------------------------------------

class _Reader:
    def __init__(self, fmt):
        self.fmt = fmt
        self._compiled = {}

    def read(self, node, path):
        """The value at `path` on `node` (a dict, an element or a CSV row), or None."""
        if node is None:
            return None
        if self.fmt == 'json':
            expr = self._compiled.get(path)
            if expr is None:
                expr = self._compiled[path] = parse_jsonpath(path)
            try:
                matches = expr.find(node)
            except Exception:  # noqa: BLE001 - a path that cannot be applied to this node reads as nothing
                return None
            return matches[0].value if matches else None
        if self.fmt == 'xml':
            element_path, attribute = schema.split_xml_path(path)
            try:
                target = node if not element_path else node.find(element_path)
            except SyntaxError:
                return None
            if target is None:
                return None
            if attribute is not None:
                return target.get(attribute)
            return target.text if target.text is not None else ''
        return node.get(path)


def _base(item, scope, depth):
    if scope == 'ancestor':
        return item.ancestors[depth - 1] if len(item.ancestors) >= depth else None
    return item.value


def _render(template, item, reader):
    out = []
    for kind, value in schema.parse_template(template):
        if kind == 'text':
            out.append(value)
        elif kind == 'path':
            out.append(_text(reader.read(item.value, value)))
        else:
            depth, path = value
            out.append(_text(reader.read(_base(item, 'ancestor', depth), path)))
    return ''.join(out)


# ---------------------------------------------------------------------------
# Transforms: total functions over whatever a path read
# ---------------------------------------------------------------------------

def _text(value):
    if value is None or isinstance(value, (list, dict)):
        return ''
    return str(value).strip()


def _is_blank(value):
    return value is None or (isinstance(value, str) and not value.strip()) or (isinstance(value, (list, dict)) and not value)


def _t_first(value, params, ctx):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _t_join(value, params, ctx):
    if isinstance(value, list):
        return params['sep'].join(str(v) for v in value if v is not None and not isinstance(v, (list, dict)))
    if isinstance(value, dict):
        return None
    return value


def _t_split(value, params, ctx):
    text = _text(value)
    if not text:
        return None
    parts = text.split(params['sep'])
    index = params['index']
    try:
        return parts[index]
    except IndexError:
        return None


def _t_strip_prefix(value, params, ctx):
    text = _text(value)
    return text[len(params['value']):] if text.startswith(params['value']) else text


def _t_strip_suffix(value, params, ctx):
    text = _text(value)
    return text[:-len(params['value'])] if params['value'] and text.endswith(params['value']) else text


def _t_prefix(value, params, ctx):
    text = _text(value)
    return params['value'] + text if text else text


def _t_suffix(value, params, ctx):
    text = _text(value)
    return text + params['value'] if text else text


def _t_lower(value, params, ctx):
    return _text(value).lower()


def _t_upper(value, params, ctx):
    return _text(value).upper()


def _t_trim(value, params, ctx):
    return _text(value)


def _t_number(value, params, ctx):
    if value is None or isinstance(value, (bool, list, dict)):
        return None
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number == number and number not in (float('inf'), float('-inf')) else None


def _t_int(value, params, ctx):
    number = _t_number(value, params, ctx)
    if number is None or number < 0:
        return None
    return int(number)


def _t_default(value, params, ctx):
    if _is_blank(value):
        return _render(params['value'], ctx['item'], ctx['reader'])
    return value


def _t_cve_id(value, params, ctx):
    text = _text(value).upper()
    match = CVE_ID.match(text)
    return match.group(0).strip() if match else ''


def _t_cwe_number(value, params, ctx):
    return cwe_number(value if not isinstance(value, (list, dict)) else None)


def _t_ghsa_id(value, params, ctx):
    return normalize_ghsa_id(_text(value)) or ''


def _t_file_line(value, params, ctx):
    text = _text(value)
    match = _FILE_LINE_RE.match(text)
    if params['part'] == 'file':
        return match.group(1) if match else text
    return int(match.group(2)) if match else None


def _t_severity_from_cvss(value, params, ctx):
    return severity_from_cvss(value if not isinstance(value, (list, dict)) else None)


def _t_truncate(value, params, ctx):
    return _text(value)[:params['length']]


def _t_url_host(value, params, ctx):
    text = _text(value)
    if '://' in text:
        try:
            return (urlsplit(text).hostname or '').lower()
        except ValueError:
            return ''
    match = _HOST_PORT_RE.match(text)
    return match.group(1) if match else text


def _t_map(value, params, ctx):
    key = _text(value)
    table = params['table']
    if key in table:
        return table[key]
    lowered = key.lower()
    for word, mapped in table.items():
        if word.lower() == lowered:
            return mapped
    return params.get('default', '')


_TRANSFORMS = {
    'first': _t_first, 'join': _t_join, 'split': _t_split, 'strip_prefix': _t_strip_prefix,
    'strip_suffix': _t_strip_suffix, 'prefix': _t_prefix, 'suffix': _t_suffix, 'lower': _t_lower,
    'upper': _t_upper, 'trim': _t_trim, 'number': _t_number, 'int': _t_int, 'default': _t_default,
    'cve_id': _t_cve_id, 'cwe_number': _t_cwe_number, 'ghsa_id': _t_ghsa_id, 'file_line': _t_file_line,
    'severity_from_cvss': _t_severity_from_cvss, 'truncate': _t_truncate, 'url_host': _t_url_host, 'map': _t_map,
}
assert set(_TRANSFORMS) == set(schema.TRANSFORMS)


# ---------------------------------------------------------------------------
# One finding
# ---------------------------------------------------------------------------

def _raw_value(spec, item, reader):
    if 'const' in spec:
        return spec['const']
    if 'concat' in spec:
        return ''.join(_render(part, item, reader) for part in spec['concat'])
    return reader.read(_base(item, spec.get('scope', 'item'), spec.get('depth', 1)), spec['path'])


def _field_value(name, spec, item, reader, run):
    value = _raw_value(spec, item, reader)
    ctx = {'item': item, 'reader': reader}
    for transform in spec.get('transforms') or []:
        value = _TRANSFORMS[transform['op']](value, transform, ctx)
    if name in schema.INTEGER_FIELDS:
        number = _t_int(value, None, ctx) if not isinstance(value, int) or isinstance(value, bool) else (value if value >= 0 else None)
        if number is not None and number > INTEGER_MAX:
            # The column is a 32-bit integer: a larger number never stored (the insert failed), so no identity moves.
            number = None
        if number is None and not _is_blank(value):
            run.notes[f'{name}: not a whole number that fits the column (value left unread)'] += 1
        value = number
    elif name in schema.FLOAT_FIELDS:
        number = _t_number(value, None, ctx)
        if number is None and not _is_blank(value):
            run.notes[f'{name}: not a finite number (value left unread)'] += 1
        elif name == 'cvssv3_score' and number is not None and not CVSS_SCORE_RANGE[0] <= number <= CVSS_SCORE_RANGE[1]:
            # `ParsedFinding` would drop it silently (CVSS-FINITE); say so here as well.
            run.notes[f'{name}: outside the 0 to 10 scale (value left unread)'] += 1
            number = None
        value = number
    elif isinstance(value, list):
        run.notes[f'{name}: list value (add first or join)'] += 1
        value = ''
    elif isinstance(value, dict):
        run.notes[f'{name}: nested object'] += 1
        value = ''
    else:
        value = _text(value)
    if value is not None and value != '':
        run.filled[name] += 1
    return value


def _section_findings(section, items, reader, scanner, doc_tags, run, filename):
    fields = {name: schema.normalize_field(spec) for name, spec in section['fields'].items()}
    severity_table = section.get('severity') or {}
    words = SeverityWords(scanner, severity_table.get('mapping') or {})
    tally = words.tally()
    unknown = severity_table.get('unknown', 'Info')
    class_tag = _CLASS_TAG.get(section.get('scan_class', 'vulnerability'))
    tags = [BASE_TAG] + ([class_tag] if class_tag else []) + list(doc_tags)
    findings = []
    for item in items:
        values = {name: _field_value(name, spec, item, reader, run) for name, spec in fields.items()}
        raw_word = values.get('severity') or ''
        severity = words.lookup(raw_word)
        if severity is None:
            severity = _SEVERITY_BY_LOWER.get(raw_word.lower())
        if severity is None:
            tally.miss(raw_word)
            severity = unknown
        kwargs = {}
        for name in schema.OUTPUT_FIELDS:
            if name == 'severity':
                continue
            attribute = schema.OUTPUT_TO_ATTRIBUTE.get(name, name)
            if name in values:
                kwargs[attribute] = values[name]
        if not kwargs.get('title'):
            kwargs['title'] = TITLE_FALLBACK
        kwargs.setdefault('description', '')
        for integer in schema.INTEGER_FIELDS:
            if kwargs.get(integer) == '':
                kwargs[integer] = None
        findings.append(ParsedFinding(severity=severity, scanner_severity=raw_word, tags=list(tags), **kwargs))
    run.unrecognised.update(tally.unrecognised)
    tally.flush(filename)
    return findings


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run_definition(doc, content, filename, scanner='custom') -> V2Run:
    """Read `content` under the v2 document `doc`. `SchemaError` for an invalid document, `ParseError` for a report
    that is not the declared format; otherwise a `V2Run`."""
    schema.check(doc)
    fmt = doc['file_format']
    payload = load_payload(fmt, content, filename)
    reader = _Reader(fmt)
    run = V2Run()
    parents = {child: parent for parent in payload.iter() for child in parent} if fmt == 'xml' else None
    doc_tags = doc.get('tags') or []
    for section in doc['sections']:
        if fmt == 'json':
            items = _json_items(payload, section, run)
        elif fmt == 'xml':
            items = _xml_items(payload, section, parents)
        else:
            items = [_Item(row, []) for row in payload]
        findings = _section_findings(section, items, reader, scanner, doc_tags, run, filename)
        run.section_counts[section['name']] = len(findings)
        run.findings.extend(findings)
        run.sections.extend([section['name']] * len(findings))
    return run
