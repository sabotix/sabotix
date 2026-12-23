"""The custom-parser definition schema, version 2 (PARSE-14 part 1): a closed vocabulary, validated strictly.

A v2 definition is a JSON document stored in `NativeParserDefinition.definition` (`schema_version == 2`). It is what
the parser builder's model proposes and what an administrator edits; it is never code. `UniversalParser` reads it
through `services/parsers/universal_v2.py`. Everything the document may say is listed here:

- **sections** (1..MAX_SECTIONS): each one a `findings_path` (JSONPath for JSON, ElementTree XPath for XML, none for
  CSV), a `scan_class` (`vulnerability|misconfiguration|secret|license`), its `fields` and its `severity` table.
- **a field's source**: exactly one of `path` (read on the finding, or on an enclosing object with `scope: ancestor`
  and `depth`), `const`, or `concat` (a list of literal parts and `{path}` / `{ancestor:n:path}` placeholders).
- **transforms** (`TRANSFORMS`, at most MAX_TRANSFORMS per field): named operations with checked parameters. No
  regular expressions and no JSONPath filter expressions (decision K7): every operation is total, bounded and cheap.
- **output fields** (`OUTPUT_FIELDS`): a subset of `ParsedFinding`'s own attributes. Evidence and state attributes
  (`scanner_evidence`, `cve_record`, `suppression`, `verified`, `dast_evidence`) cannot be written by a definition.
- **severities**: the table's values and `unknown` come from `severity_words.SEVERITIES`.
- **dedup_fields**: mapped `ParsedFinding` attributes that are not volatile (`VOLATILE_FIELDS`); they decide the
  stored `hash_code`, so a volatile one would split findings on every rescore.

The size limits are code constants, not settings: nobody tunes them, and a definition that exceeds one is rejected
with the field named. `validate` returns every problem it finds; `check` raises `SchemaError` with the same list.
"""
import json
import re
from collections import namedtuple

import defusedxml.ElementTree as ET
from jsonpath_ng import parse as parse_jsonpath

from services.parsers.severity_words import SEVERITIES

SCHEMA_VERSION = 2

# Size limits (code constants).
MAX_DEFINITION_BYTES = 64 * 1024
MAX_SECTIONS = 8
MAX_FIELDS_PER_SECTION = 40
MAX_PATH_LENGTH = 500
MAX_TRANSFORMS = 5
MAX_SEVERITY_MAPPING = 64
MAX_DEDUP_FIELDS = 6
MAX_CONCAT_PARTS = 8
MAX_TAGS = 10
MAX_TAG_LENGTH = 40
MAX_ANCESTOR_DEPTH = 6
MAX_TRUNCATE = 4000
MAX_SEPARATOR = 64
MAX_MAP_TABLE = 64
MAX_PARAM_TEXT = 500
MAX_SECTION_NAME = 60

FILE_FORMATS = ('json', 'xml', 'csv')
SCAN_CLASSES = ('vulnerability', 'misconfiguration', 'secret', 'license')
SCOPES = ('item', 'ancestor')

#: The fields a definition may write, by their definition name. All but `unique_id` are `ParsedFinding` attributes
#: of the same name; `unique_id` is `unique_id_from_tool` (the v1 form's name, kept).
OUTPUT_FIELDS = (
    'title', 'severity', 'description', 'mitigation', 'refs', 'component_name', 'component_version', 'file_path',
    'line', 'cve', 'cwe', 'unique_id', 'advisory_id', 'cvssv3_score', 'ecosystem', 'purl_namespace',
    'endpoint_method', 'endpoint_param', 'steps_to_reproduce',
)
OUTPUT_TO_ATTRIBUTE = {'unique_id': 'unique_id_from_tool'}
ATTRIBUTE_TO_OUTPUT = {'unique_id_from_tool': 'unique_id'}
REQUIRED_FIELDS = ('title', 'severity')
#: Output fields read as numbers.
INTEGER_FIELDS = ('line',)
FLOAT_FIELDS = ('cvssv3_score',)

#: `ParsedFinding` attributes a definition may hash on (`DedupService.compute_hash` fields) ...
DEDUP_FIELDS_ALLOWED = (
    'unique_id_from_tool', 'title', 'cwe', 'file_path', 'line', 'component_name', 'component_version', 'cve',
    'advisory_id', 'ecosystem', 'purl_namespace', 'endpoint_method', 'endpoint_param',
)
#: ... and the ones it may not: they change between runs of one scanner without the finding changing.
VOLATILE_FIELDS = ('severity', 'description', 'mitigation', 'refs', 'cvssv3_score', 'steps_to_reproduce')

#: Parameter kinds: how a transform's parameters are checked.
_TEXT, _TEMPLATE, _SEP, _INT, _LENGTH, _TABLE, _PART = 'text', 'template', 'sep', 'int', 'length', 'table', 'part'

#: The closed transform vocabulary: op → (required parameters, optional parameters), each `name: kind`.
TRANSFORMS = {
    'first': ({}, {}),
    'join': ({'sep': _SEP}, {}),
    'split': ({'sep': _SEP, 'index': _INT}, {}),
    'strip_prefix': ({'value': _TEXT}, {}),
    'strip_suffix': ({'value': _TEXT}, {}),
    'prefix': ({'value': _TEXT}, {}),
    'suffix': ({'value': _TEXT}, {}),
    'lower': ({}, {}),
    'upper': ({}, {}),
    'trim': ({}, {}),
    'number': ({}, {}),
    'int': ({}, {}),
    'default': ({'value': _TEMPLATE}, {}),
    'cve_id': ({}, {}),
    'cwe_number': ({}, {}),
    'ghsa_id': ({}, {}),
    'file_line': ({'part': _PART}, {}),
    'severity_from_cvss': ({}, {}),
    'truncate': ({'length': _LENGTH}, {}),
    'url_host': ({}, {}),
    'map': ({'table': _TABLE}, {'default': _TEXT}),
}
FILE_LINE_PARTS = ('file', 'line')

_TOP_KEYS = {'schema_version', 'file_format', 'sections', 'dedup_fields', 'tags'}
_SECTION_KEYS = {'name', 'findings_path', 'scan_class', 'fields', 'severity'}
_SEVERITY_KEYS = {'mapping', 'unknown'}
_FIELD_KEYS = {'path', 'scope', 'depth', 'const', 'concat', 'transforms'}
_TAG_RE = re.compile(r'^[a-z0-9:_-]+$')
_SECTION_NAME_RE = re.compile(r'^[A-Za-z0-9 _.-]+$')
_PLACEHOLDER_RE = re.compile(r'\{([^{}]*)\}')
_ANCESTOR_PLACEHOLDER_RE = re.compile(r'^ancestor:(\d+):(.+)$', re.S)
_XML_ATTRIBUTE_RE = re.compile(r'^[A-Za-z_][\w.-]*$')
_XPATH_PROBE = ET.fromstring('<probe/>')

Problem = namedtuple('Problem', 'path message')


class SchemaError(ValueError):
    """A definition the vocabulary refuses; `errors` lists every `Problem`."""

    def __init__(self, errors):
        self.errors = list(errors)
        super().__init__('; '.join(f'{p.path}: {p.message}' for p in self.errors) or 'invalid definition')


def is_v2(definition) -> bool:
    """Whether a stored row (or a stand-in) carries a v2 document; a row without the columns is v1."""
    return (getattr(definition, 'schema_version', 1) == SCHEMA_VERSION
            and isinstance(getattr(definition, 'definition', None), dict))


def check(doc) -> dict:
    """`doc`, or `SchemaError` with every problem."""
    problems = validate(doc)
    if problems:
        raise SchemaError(problems)
    return doc


def validate(doc) -> list:
    """Every `Problem` with `doc`; an empty list means the document is valid."""
    problems = []
    if not isinstance(doc, dict):
        return [Problem('$', 'the definition must be a JSON object')]
    try:
        size = len(json.dumps(doc, ensure_ascii=False).encode('utf-8'))
    except (TypeError, ValueError) as exc:
        return [Problem('$', f'the definition is not plain JSON: {exc}')]
    if size > MAX_DEFINITION_BYTES:
        return [Problem('$', f'the definition is {size} bytes; at most {MAX_DEFINITION_BYTES} bytes are allowed')]

    for key in sorted(set(doc) - _TOP_KEYS):
        problems.append(Problem('$', f"unknown key '{key}'"))
    if doc.get('schema_version') != SCHEMA_VERSION:
        problems.append(Problem('schema_version', f'must be {SCHEMA_VERSION}'))
    fmt = doc.get('file_format')
    if fmt not in FILE_FORMATS:
        problems.append(Problem('file_format', f"must be one of {', '.join(FILE_FORMATS)}"))
        fmt = None

    sections = doc.get('sections')
    mapped = set()
    if not isinstance(sections, list) or not 1 <= len(sections) <= MAX_SECTIONS:
        problems.append(Problem('sections', f'sections must have 1..{MAX_SECTIONS} entries'))
    else:
        names = set()
        for index, section in enumerate(sections):
            mapped |= _validate_section(section, f'sections[{index}]', fmt, names, problems)

    _validate_dedup_fields(doc.get('dedup_fields'), mapped, problems)
    _validate_tags(doc.get('tags'), problems)
    return problems


def _validate_section(section, where, fmt, names, problems) -> set:
    """Problems of one section; returns the output fields it maps."""
    if not isinstance(section, dict):
        problems.append(Problem(where, 'a section must be an object'))
        return set()
    for key in sorted(set(section) - _SECTION_KEYS):
        problems.append(Problem(where, f"unknown key '{key}'"))
    name = section.get('name')
    if not isinstance(name, str) or not name.strip() or len(name) > MAX_SECTION_NAME or not _SECTION_NAME_RE.match(name):
        problems.append(Problem(f'{where}.name', f'a section name is 1..{MAX_SECTION_NAME} letters, digits, spaces, '
                                                 f'"_", "." or "-"'))
    elif name in names:
        problems.append(Problem(f'{where}.name', f"duplicate section name '{name}'"))
    else:
        names.add(name)

    path = section.get('findings_path')
    if fmt == 'csv':
        if path not in (None, ''):
            problems.append(Problem(f'{where}.findings_path', 'a CSV section has no findings_path: every row is a finding'))
    elif fmt is not None:
        if not isinstance(path, str) or not path.strip():
            problems.append(Problem(f'{where}.findings_path', 'findings_path is required'))
        else:
            _validate_path(path, fmt, f'{where}.findings_path', problems, container=True)

    scan_class = section.get('scan_class', 'vulnerability')
    if scan_class not in SCAN_CLASSES:
        problems.append(Problem(f'{where}.scan_class', f"must be one of {', '.join(SCAN_CLASSES)}"))

    fields = section.get('fields')
    mapped = set()
    if not isinstance(fields, dict) or not fields:
        problems.append(Problem(f'{where}.fields', 'fields must be a non-empty object'))
    else:
        if len(fields) > MAX_FIELDS_PER_SECTION:
            problems.append(Problem(f'{where}.fields', f'at most {MAX_FIELDS_PER_SECTION} fields per section'))
        for required in REQUIRED_FIELDS:
            if required not in fields:
                problems.append(Problem(f'{where}.fields', f"'{required}' is required"))
        for field_name in sorted(fields):
            if field_name not in OUTPUT_FIELDS:
                problems.append(Problem(f'{where}.fields.{field_name}', 'not an output field a definition may write'))
                continue
            mapped.add(field_name)
            _validate_field(fields[field_name], fmt, f'{where}.fields.{field_name}', problems)

    severity = section.get('severity', {})
    if not isinstance(severity, dict):
        problems.append(Problem(f'{where}.severity', 'severity must be an object'))
    else:
        for key in sorted(set(severity) - _SEVERITY_KEYS):
            problems.append(Problem(f'{where}.severity', f"unknown key '{key}'"))
        mapping = severity.get('mapping', {})
        if not isinstance(mapping, dict):
            problems.append(Problem(f'{where}.severity.mapping', 'mapping must be an object'))
        else:
            if len(mapping) > MAX_SEVERITY_MAPPING:
                problems.append(Problem(f'{where}.severity.mapping', f'at most {MAX_SEVERITY_MAPPING} entries'))
            for word, value in mapping.items():
                if not isinstance(word, str) or len(word) > MAX_PARAM_TEXT:
                    problems.append(Problem(f'{where}.severity.mapping', 'a word is text of at most '
                                                                         f'{MAX_PARAM_TEXT} characters'))
                elif value not in SEVERITIES:
                    problems.append(Problem(f'{where}.severity.mapping',
                                            f"maps '{word}' to '{value}', not one of {', '.join(SEVERITIES)}"))
        unknown = severity.get('unknown', 'Info')
        if unknown not in SEVERITIES:
            problems.append(Problem(f'{where}.severity.unknown', f"must be one of {', '.join(SEVERITIES)}"))
    return mapped


def normalize_field(spec):
    """A field's spec as an object: the string shorthand is `{'path': <string>}`."""
    return {'path': spec} if isinstance(spec, str) else spec


def _validate_field(spec, fmt, where, problems):
    spec = normalize_field(spec)
    if not isinstance(spec, dict):
        problems.append(Problem(where, 'a field is a path (text) or an object'))
        return
    for key in sorted(set(spec) - _FIELD_KEYS):
        problems.append(Problem(where, f"unknown key '{key}'"))
    sources = [key for key in ('path', 'const', 'concat') if key in spec]
    if len(sources) != 1:
        problems.append(Problem(where, "exactly one of 'path', 'const' or 'concat' names the field's source"))
        return
    source = sources[0]
    scope = spec.get('scope', 'item')
    depth = spec.get('depth')
    if source != 'path' and ('scope' in spec or 'depth' in spec):
        problems.append(Problem(where, "'scope' and 'depth' apply to 'path' only"))
    if scope not in SCOPES:
        problems.append(Problem(f'{where}.scope', f"scope must be one of {', '.join(SCOPES)}"))
    elif scope == 'ancestor':
        if fmt == 'csv':
            problems.append(Problem(where, 'ancestor scope is not available for csv: a row has no enclosing object'))
        if not isinstance(depth, int) or isinstance(depth, bool) or not 1 <= depth <= MAX_ANCESTOR_DEPTH:
            problems.append(Problem(f'{where}.depth', f'depth must be an integer 1..{MAX_ANCESTOR_DEPTH}'))
    elif depth is not None:
        problems.append(Problem(f'{where}.depth', "depth applies to scope 'ancestor' only"))

    if source == 'path':
        path = spec['path']
        if not isinstance(path, str) or not path.strip():
            problems.append(Problem(where, 'path must be non-empty text'))
        else:
            _validate_path(path, fmt, where, problems)
    elif source == 'const':
        value = spec['const']
        if not isinstance(value, (str, int, float)) or isinstance(value, bool) or len(str(value)) > MAX_PARAM_TEXT:
            problems.append(Problem(where, f'const is text or a number of at most {MAX_PARAM_TEXT} characters'))
    else:
        parts = spec['concat']
        if not isinstance(parts, list) or not 1 <= len(parts) <= MAX_CONCAT_PARTS:
            problems.append(Problem(where, f'concat is a list of 1..{MAX_CONCAT_PARTS} parts'))
        else:
            for part in parts:
                _validate_template(part, fmt, where, problems)

    transforms = spec.get('transforms', [])
    if not isinstance(transforms, list):
        problems.append(Problem(where, 'transforms must be a list'))
        return
    if len(transforms) > MAX_TRANSFORMS:
        problems.append(Problem(where, f'at most {MAX_TRANSFORMS} transforms per field'))
    for transform in transforms:
        _validate_transform(transform, fmt, where, problems)


def _validate_transform(transform, fmt, where, problems):
    if not isinstance(transform, dict) or not isinstance(transform.get('op'), str):
        problems.append(Problem(where, "a transform is an object with an 'op'"))
        return
    op = transform['op']
    if op not in TRANSFORMS:
        problems.append(Problem(where, f"unknown transform '{op}'"))
        return
    required, optional = TRANSFORMS[op]
    allowed = {'op', *required, *optional}
    for key in sorted(set(transform) - allowed):
        problems.append(Problem(where, f"{op}: unexpected parameter '{key}'"))
    for name in required:
        if name not in transform:
            problems.append(Problem(where, f"{op}: missing parameter '{name}'"))
    for name, kind in {**required, **optional}.items():
        if name in transform:
            _validate_param(op, name, kind, transform[name], fmt, where, problems)


def _validate_param(op, name, kind, value, fmt, where, problems):
    bad = None
    if kind == _TEXT:
        if not isinstance(value, str) or len(value) > MAX_PARAM_TEXT:
            bad = f'text of at most {MAX_PARAM_TEXT} characters'
    elif kind == _TEMPLATE:
        if not isinstance(value, str) or len(value) > MAX_PARAM_TEXT:
            bad = f'text of at most {MAX_PARAM_TEXT} characters'
        else:
            _validate_template(value, fmt, where, problems)
    elif kind == _SEP:
        if not isinstance(value, str) or not 1 <= len(value) <= MAX_SEPARATOR:
            bad = f'a separator of 1..{MAX_SEPARATOR} characters'
    elif kind == _INT:
        if not isinstance(value, int) or isinstance(value, bool):
            bad = 'an integer'
    elif kind == _LENGTH:
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_TRUNCATE:
            bad = f'an integer 1..{MAX_TRUNCATE}'
    elif kind == _TABLE:
        if (not isinstance(value, dict) or len(value) > MAX_MAP_TABLE
                or not all(isinstance(k, str) and isinstance(v, str) and len(k) <= MAX_PARAM_TEXT
                           and len(v) <= MAX_PARAM_TEXT for k, v in value.items())):
            bad = f'an object of at most {MAX_MAP_TABLE} text entries'
    elif kind == _PART:
        if value not in FILE_LINE_PARTS:
            bad = f"one of {', '.join(FILE_LINE_PARTS)}"
    if bad:
        problems.append(Problem(where, f"{op}: parameter '{name}' must be {bad}"))


def parse_template(template):
    """[(kind, value)] for a concat part or a default: ('text', s), ('path', p) or ('ancestor', (depth, p)).

    Raises ValueError for an unbalanced brace or a malformed placeholder; `validate` reports it.
    """
    parts, position = [], 0
    for match in _PLACEHOLDER_RE.finditer(template):
        if match.start() > position:
            parts.append(('text', template[position:match.start()]))
        inner = match.group(1)
        ancestor = _ANCESTOR_PLACEHOLDER_RE.match(inner)
        if ancestor:
            depth = int(ancestor.group(1))
            if not 1 <= depth <= MAX_ANCESTOR_DEPTH:
                raise ValueError(f"placeholder '{{{inner}}}': depth must be 1..{MAX_ANCESTOR_DEPTH}")
            parts.append(('ancestor', (depth, ancestor.group(2))))
        elif inner.startswith('ancestor:'):
            raise ValueError(f"placeholder '{{{inner}}}': expected {{ancestor:<depth>:<path>}}")
        elif not inner.strip():
            raise ValueError('an empty placeholder {}')
        else:
            parts.append(('path', inner))
        position = match.end()
    rest = template[position:]
    if '{' in rest or '}' in rest:
        raise ValueError('a brace must wrap a placeholder: {path} or {ancestor:n:path}')
    if rest:
        parts.append(('text', rest))
    return parts


def _validate_template(template, fmt, where, problems):
    if not isinstance(template, str) or len(template) > MAX_PARAM_TEXT:
        problems.append(Problem(where, f'a template part is text of at most {MAX_PARAM_TEXT} characters'))
        return
    try:
        parts = parse_template(template)
    except ValueError as exc:
        problems.append(Problem(where, str(exc)))
        return
    for kind, value in parts:
        if kind == 'path':
            _validate_path(value, fmt, where, problems)
        elif kind == 'ancestor':
            if fmt == 'csv':
                problems.append(Problem(where, 'ancestor placeholders are not available for csv'))
            _validate_path(value[1], fmt, where, problems)


def _validate_path(path, fmt, where, problems, container=False):
    """Whether `path` compiles for `fmt`; a problem names `where`."""
    if not isinstance(path, str) or not path.strip():
        problems.append(Problem(where, 'a path must be non-empty text'))
        return
    if len(path) > MAX_PATH_LENGTH:
        problems.append(Problem(where, f'a path is at most {MAX_PATH_LENGTH} characters'))
        return
    if fmt == 'json':
        if '?(' in path or '?[' in path:
            problems.append(Problem(where, 'JSONPath filter expressions are not supported'))
            return
        try:
            parse_jsonpath(path)
        except Exception as exc:  # noqa: BLE001 - jsonpath_ng raises its own and lexer errors
            problems.append(Problem(where, f'not a JSONPath expression: {str(exc)[:120]}'))
    elif fmt == 'xml':
        element_path, attribute = split_xml_path(path)
        if attribute is not None and not _XML_ATTRIBUTE_RE.match(attribute):
            problems.append(Problem(where, f"not an attribute name: '@{attribute}'"))
        if element_path:
            try:
                _XPATH_PROBE.findall(element_path)
            except SyntaxError as exc:
                problems.append(Problem(where, f'not an XPath expression ElementTree reads: {str(exc)[:120]}'))
            except Exception as exc:  # noqa: BLE001
                problems.append(Problem(where, f'not an XPath expression: {str(exc)[:120]}'))
        elif container:
            problems.append(Problem(where, 'a findings_path names elements, not an attribute'))
    # csv: a column header; any text.


def split_xml_path(path):
    """(element path, attribute name | None) of an XML field path: `@a` → ('', 'a'); `x/y/@a` → ('x/y', 'a');
    `x/y` → ('x/y', None)."""
    if path.startswith('@'):
        return '', path[1:]
    if '/@' in path:
        element_path, attribute = path.rsplit('/@', 1)
        return element_path, attribute
    return path, None


def _validate_dedup_fields(fields, mapped, problems):
    if not isinstance(fields, list) or not fields:
        problems.append(Problem('dedup_fields', 'dedup_fields must name at least one field'))
        return
    if len(fields) > MAX_DEDUP_FIELDS:
        problems.append(Problem('dedup_fields', f'at most {MAX_DEDUP_FIELDS} dedup fields'))
    seen = set()
    for field in fields:
        if not isinstance(field, str):
            problems.append(Problem('dedup_fields', 'a dedup field is a name'))
            continue
        if field in seen:
            problems.append(Problem('dedup_fields', f"'{field}' is listed twice"))
        seen.add(field)
        if field in VOLATILE_FIELDS:
            problems.append(Problem('dedup_fields', f"'{field}' is volatile: it changes between runs without the "
                                                    f"finding changing, so it cannot decide an identity"))
        elif field not in DEDUP_FIELDS_ALLOWED:
            problems.append(Problem('dedup_fields', f"'{field}' is not a field an identity may hash on"))
        elif ATTRIBUTE_TO_OUTPUT.get(field, field) not in mapped:
            problems.append(Problem('dedup_fields', f"'{field}' is not mapped by any section"))


def _validate_tags(tags, problems):
    if tags is None:
        return
    if not isinstance(tags, list) or len(tags) > MAX_TAGS:
        problems.append(Problem('tags', f'tags is a list of at most {MAX_TAGS} entries'))
        return
    for tag in tags:
        if not isinstance(tag, str) or not 1 <= len(tag) <= MAX_TAG_LENGTH or not _TAG_RE.match(tag):
            problems.append(Problem('tags', f'a tag is 1..{MAX_TAG_LENGTH} of a-z, 0-9, ":", "_" or "-"'))


def identity_fields(doc) -> dict:
    """What decides a finding's identity under `doc`: the format, the dedup fields and, per section, its findings
    path and the specs of the fields the dedup fields read. Two documents with equal identity fields store the same
    `hash_code` for the same report; a revision whose identity fields differ is an identity change (decision K5)."""
    dedup = list(doc.get('dedup_fields') or [])
    wanted = {ATTRIBUTE_TO_OUTPUT.get(field, field) for field in dedup}
    sections = []
    for section in doc.get('sections') or []:
        if not isinstance(section, dict):
            continue
        fields = section.get('fields') if isinstance(section.get('fields'), dict) else {}
        sections.append({
            'name': section.get('name'),
            'findings_path': section.get('findings_path'),
            'fields': {name: normalize_field(fields[name]) for name in sorted(fields) if name in wanted},
        })
    return {'file_format': doc.get('file_format'), 'dedup_fields': dedup, 'sections': sections}


def source_paths(spec) -> list:
    """The report paths a field spec reads (its path, or every placeholder of its concat and defaults)."""
    spec = normalize_field(spec)
    if not isinstance(spec, dict):
        return []
    paths = []
    if isinstance(spec.get('path'), str):
        paths.append(spec['path'])
    templates = list(spec.get('concat') or []) if isinstance(spec.get('concat'), list) else []
    for transform in spec.get('transforms') or []:
        if isinstance(transform, dict) and transform.get('op') == 'default' and isinstance(transform.get('value'), str):
            templates.append(transform['value'])
    for template in templates:
        try:
            parts = parse_template(template)
        except ValueError:
            continue
        for kind, value in parts:
            if kind == 'path':
                paths.append(value)
            elif kind == 'ancestor':
                paths.append(value[1])
    return paths
