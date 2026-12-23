"""CycloneDX XML (spec 1.4 to 1.7), read into the dictionaries the JSON reader reads (PARSE-11).

`cyclonedx.py` maps a BOM to findings from the dictionaries a JSON BOM loads into: `components[{bom-ref, name, version,
group, purl}]` and `vulnerabilities[{id, description, detail, recommendation, ratings[{severity}], references[{id}],
affects[{ref}]}]`. This module turns the XML of the same BOM into exactly those, one element at a time, so the mapping
is one piece of code and a BOM and its JSON twin give the same findings, identities included.

What is read, and what is not (the same as the JSON path, on purpose):

- only the top-level `bom/components/component` and `bom/vulnerabilities/vulnerability`. A component nested in another,
  `metadata/component`, and the components a vulnerability lists as its `tools` are not components of the BOM (JSON does
  not read them either; the plan takes both formats together, later). `bom/metadata` is read for one thing only, the
  BOM's making (`timestamp`, its first tool, the namespace's spec version), handed over last as METADATA for the scan
  report (RPT-01 part 1);
- only elements of the BOM's own namespace. The schema lets elements of any other namespace stand beside its own, and
  they are skipped: an `id` of another namespace is not the vulnerability's;
- the text of an element is its trimmed content, so a file indented by a tool or by hand keeps its identities.

What is refused, with `ParseError`:

- a root that is not `bom` of a CycloneDX namespace (`http://cyclonedx.org/schema/bom/<major>.<minor>`). A `<bom>` with
  no namespace names no version and is not read as CycloneDX. The version itself is not read, as JSON's `specVersion`
  is not: 1.4 to 1.7 have the same elements;
- the 1.2 and 1.3 vulnerability extension (`http://cyclonedx.org/schema/ext/vulnerability/1.0`, inside the components):
  another shape, read with another identity rule, which is not built (decision K2);
- a second `components` or `vulnerabilities` element, and anything of the schema inside `vulnerabilities` that is not a
  `vulnerability`: a report that cannot be read one way, like JSON's `"vulnerabilities": [1, "x"]`;
- malformed XML, entity declarations and external references (`xml_stream`: defused, so XXE and billion laughs stop
  before anything is expanded).

A value the format has once and the report has twice, or holds elements where text belongs, is noted and read as absent
(`base.note_unreadable`, `base.note_missing`): the report is still imported, but it no longer closes anything.

Memory: every element is converted and released as soon as it is finished (`xml_stream.release`), so a BOM is never held
whole. Only the converted components (one small dictionary each) are kept, and the vulnerabilities of a BOM that puts
them before its components, which wait for the components.
"""
import re

from . import ParseError
from .base import note_missing, note_unreadable
from .xml_stream import iter_xml, release

#: What the reader yields as `(kind, index, value)`.
COMPONENT = 'component'                       # value: the component's dictionary
COMPONENTS_COMPLETE = 'components'            # the `components` element has ended: every component has been yielded
VULNERABILITIES_LISTED = 'vulnerabilities'    # the `vulnerabilities` element is there (empty or not)
VULNERABILITY = 'vulnerability'               # value: the vulnerability's dictionary
#: RPT-01 part 1. Yielded last, once, when the whole BOM was read without a refusal: what the BOM says about its own
#: making, `{'spec_version', 'timestamp', 'tool_name', 'tool_version'}` (a key is absent when the BOM has none). Evidence
#: for the scan report only; the findings readers ignore it.
METADATA = 'metadata'

EXTENSION_REFUSAL = 'CycloneDX 1.2/1.3 vulnerability extension is not read; export CycloneDX 1.4 or later'

#: A CycloneDX BOM's namespace. The schema's own: `http://cyclonedx.org/schema/bom/1.4` and so on.
_BOM_NAMESPACE = re.compile(r'http://cyclonedx\.org/schema/bom/\d+\.\d+')
#: The 1.2/1.3 extension's namespace, whatever its version, as an ElementTree tag prefix.
_EXTENSION_TAG_PREFIX = '{http://cyclonedx.org/schema/ext/vulnerability/'

#: The elements of the top level that hold what is read, and that the schema allows once.
_SECTIONS = ('components', 'vulnerabilities')
_COMPONENT_TEXT = ('group', 'name', 'version', 'purl')
_VULNERABILITY_TEXT = ('id', 'description', 'detail', 'recommendation')
_VULNERABILITY_PARTS = _VULNERABILITY_TEXT + ('references', 'ratings', 'affects')

#: How much of a report's own text a message shows.
_SHOWN = 80

#: Sniffing: what may come before the first character of a JSON or XML document.
_LEADING = '\ufeff \t\r\n'
_SNIFF_CHUNK = 4096


def looks_like_xml(file_obj) -> bool:
    """Whether the first character of the report that is not whitespace (or a byte order mark) is `<`.

    JSON starts with `{` (or `[`), XML with `<`; nothing else tells them apart before parsing. The report is read
    from where it stands and left there. A stream that cannot say where it stands cannot be peeked at, and is JSON
    as it always was.
    """
    try:
        start = file_obj.tell()
    except Exception:
        return False
    try:
        while True:
            chunk = file_obj.read(_SNIFF_CHUNK)
            if not chunk:
                return False
            if isinstance(chunk, (bytes, bytearray)):
                chunk = bytes(chunk).decode('utf-8', errors='replace')
            significant = chunk.lstrip(_LEADING)
            if significant:
                return significant[0] == '<'
    finally:
        file_obj.seek(start)


def read_bom(file_obj):
    """Stream a CycloneDX XML BOM: yield `(kind, index, value)` for what `cyclonedx.py` maps to findings.

    `kind` is COMPONENT or VULNERABILITY (`index` is its position in its list, `value` its dictionary),
    COMPONENTS_COMPLETE when the `components` element is complete, and VULNERABILITIES_LISTED when the
    `vulnerabilities` element starts. Raises `ParseError` for anything refused (see the module docstring), after some
    of it was yielded: the caller must read to the end, and act on nothing it has not.
    """
    root = top = None
    prefix = ''                 # '{namespace}' of the root: every element that is read is in it
    made = {}                   # what `bom/metadata` says about the BOM's making (METADATA)
    sections = set()
    components = vulnerabilities = 0
    for event, elem, parent in iter_xml(file_obj):
        if parent is None:
            if event == 'start':
                root, prefix = elem, _root_prefix(elem)
            continue
        if event == 'start':
            if elem.tag.startswith(_EXTENSION_TAG_PREFIX):
                raise ParseError(EXTENSION_REFUSAL)
            if parent is root:
                top = elem
                name = _core(elem, prefix)
                if name in _SECTIONS:
                    if name in sections:
                        raise ParseError(f'more than one <{name}> in <bom>: not read, it cannot be said which is meant')
                    sections.add(name)
                    if name == 'vulnerabilities':
                        yield VULNERABILITIES_LISTED, None, None
            continue
        # The end of an element: a section of the BOM, or what a section lists.
        if parent is root:
            if elem is top and _core(elem, prefix) == 'components':
                yield COMPONENTS_COMPLETE, None, None
            release(elem, parent)
            top = None
        elif parent is top:
            section, name = _core(top, prefix), _core(elem, prefix)
            if section == 'metadata':
                # Read before `release` below empties it: only the BOM's making (METADATA), nothing else of metadata.
                if name == 'timestamp' and _plain_text(elem):
                    made['timestamp'] = _plain_text(elem)
                elif name == 'tools' and 'tool_name' not in made:
                    made.update(_first_tool(elem, prefix))
            elif section == 'components' and name == 'component':
                yield COMPONENT, components, _component(elem, f'components[{components}]', prefix)
                components += 1
            elif section == 'vulnerabilities':
                if name == 'vulnerability':
                    yield VULNERABILITY, vulnerabilities, _vulnerability(
                        elem, f'vulnerabilities[{vulnerabilities}]', prefix)
                    vulnerabilities += 1
                elif name is not None:
                    raise ParseError(f'<{_shown(name)[1:-1]}> in <vulnerabilities> is not a <vulnerability>: not read, '
                                     f'it might have been one')
            release(elem, parent)
    version = prefix.rpartition('/')[2].rstrip('}')
    yield METADATA, None, {**made, **({'spec_version': version} if version else {})}


def _plain_text(elem):
    """The trimmed text of a text element, '' when it holds elements."""
    return '' if len(elem) else (elem.text or '').strip()


def _first_tool(tools, prefix) -> dict:
    """The first tool of `metadata/tools` (1.4's `tool`, else 1.5+'s `components/component`): its name and version."""
    tool = tools.find(f'{prefix}tool')
    if tool is None:
        tool = tools.find(f'{prefix}components/{prefix}component')
    found = {}
    if tool is not None:
        for key, name in (('tool_name', 'name'), ('tool_version', 'version')):
            child = tool.find(f'{prefix}{name}')
            value = _plain_text(child) if child is not None else ''
            if value:
                found[key] = value
    return found


def _shown(text) -> str:
    """A piece of the report's own text, as a message may quote it: escaped and short."""
    return ascii(str(text))[:_SHOWN]


def _root_prefix(root) -> str:
    """'{namespace}' of the root of a CycloneDX BOM, or `ParseError` when the root is not one."""
    tag = str(root.tag)
    namespace, _, name = tag[1:].partition('}') if tag.startswith('{') else ('', '', tag)
    if name != 'bom':
        raise ParseError(f'XML root is <{_shown(name)[1:-1]}>, expected <bom>: not a CycloneDX BOM')
    if not namespace:
        raise ParseError('XML root <bom> has no CycloneDX namespace (xmlns="http://cyclonedx.org/schema/bom/1.N"), so '
                         'it names no spec version: not read as a CycloneDX BOM')
    if not _BOM_NAMESPACE.fullmatch(namespace):
        raise ParseError(f'XML root <bom> is in the namespace {_shown(namespace)}, not a CycloneDX one '
                         f'(http://cyclonedx.org/schema/bom/1.N)')
    return '{' + namespace + '}'


def _core(elem, prefix):
    """The local name of `elem` when it is in the BOM's own namespace, else None (an extension's element)."""
    tag = elem.tag
    return tag[len(prefix):] if tag.startswith(prefix) else None


def _text(elem, where):
    """The trimmed text of a text element; None, noted, when it holds elements (the XML of a JSON object there)."""
    if len(elem):
        note_unreadable(where, {}, 'text')
        return None
    return (elem.text or '').strip()


def _child_text(elem, name, prefix, where):
    """The text of the first child `name`, or None when there is none or it cannot be read."""
    for child in elem:
        if _core(child, prefix) == name:
            return _text(child, f'{where}.{name}')
    return None


def _component(elem, where, prefix):
    comp = {}
    ref = elem.get('bom-ref')
    if ref is not None:
        comp['bom-ref'] = ref.strip()
    seen = set()
    for child in elem:
        name = _core(child, prefix)
        if name in _COMPONENT_TEXT:
            if name in seen:
                note_missing(f'{where}.{name}', f'has more than one <{name}>; the first is read')
                continue
            seen.add(name)
            value = _text(child, f'{where}.{name}')
            if value is not None:
                comp[name] = value
    return comp


def _vulnerability(elem, where, prefix):
    vuln = {}
    seen = set()
    for child in elem:
        name = _core(child, prefix)
        if name not in _VULNERABILITY_PARTS:
            continue
        if name in seen:
            note_missing(f'{where}.{name}', f'has more than one <{name}>; the first is read')
            continue
        seen.add(name)
        if name in _VULNERABILITY_TEXT:
            value = _text(child, f'{where}.{name}')
            if value is not None:
                vuln[name] = value
        elif name == 'references':
            vuln[name] = [_entry(ref, 'id', prefix, f'{where}.references[{i}]')
                          for i, ref in enumerate(r for r in child if _core(r, prefix) == 'reference')]
        elif name == 'ratings':
            vuln[name] = [_entry(rating, 'severity', prefix, f'{where}.ratings[{i}]')
                          for i, rating in enumerate(r for r in child if _core(r, prefix) == 'rating')]
        else:
            vuln[name] = _affects(child, f'{where}.affects', prefix)
    return vuln


def _entry(elem, name, prefix, where):
    """`{name: text}` for an entry of a list (a reference's id, a rating's severity, a target's ref), else `{}`."""
    value = _child_text(elem, name, prefix, where)
    return {} if value is None else {name: value}


def _affects(elem, where, prefix):
    """One `{ref}` for each `target`. Another element of the schema in `affects` is noted: it might have been one."""
    targets = []
    for position, child in enumerate(elem):
        name = _core(child, prefix)
        if name == 'target':
            targets.append(_entry(child, 'ref', prefix, f'{where}[{len(targets)}]'))
        elif name is not None:
            note_missing(f'{where}[{position}]', f'is <{_shown(name)[1:-1]}>, not a <target>')
    return targets
