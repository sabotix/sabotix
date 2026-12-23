"""PARSE-09: a seeded mutation fuzzer for the eight legacy parsers, standard library only (decision K1).

Plan: internal plan PARSE-09, "Tasarım". Used by `tests/test_parse_09_fuzz_smoke.py` (every
run, fixed seed) and `tests/test_parse_09_fuzz_deep.py` (only with PARSER_FUZZ_DEEP=1). Pure Python: no database.

Every input is made from a fixture in `tests/fixtures/parsers/` and the seed, and nothing generated is committed. A
failure names its case as (parser, fixture, mutator, where, value, seed), and `python -m tests.parser_fuzz` with
that seed makes the same input again. PARSER_FUZZ_SEED overrides the seed.

Mutators
- JSON: a value of another type at a path (`type`), a key or list item removed (`delete`), a list item repeated
  (`duplicate`); deep only: a 64 KB string (`long`) and deeply nested arrays (`deep`). An empty value of the
  same type (`[]` for an array, `{}`, `''`) is `empty`: another valid report, not a wrong type.
- Bytes, every fixture: a byte that is not UTF-8 inside a string (`utf8`), NUL (`nul`), a cut at a random offset
  (`truncate`), a UTF-8 BOM (`bom`), CRLF line ends (`crlf`). A BOM in front of a text report (not an FPR) is
  ignored, so that case is held to reading exactly as the report does (oracle `bom`).
- XML: a closing tag removed (`xml-unclosed`), an external entity (`xml-xxe`), nested entities (`xml-laughs`), a text
  or attribute value replaced (`xml-text`); deep only: 64 KB of template markup in a Fortify description
  (`xml-long`).
- FPR (ZIP): cut (`zip-truncated`), the FVDL member renamed (`zip-renamed`), a member that claims more bytes than
  the parser reads (`zip-bomb`), the XML mutators applied to the FVDL inside (`zip-inner`, deep only).

Oracles (what a failure is)
- `crash`: parse_report raised anything but ParseError. The import would answer 500.
- `slow`: one parse took longer than max(2 s, 20 x the clean fixture's time, scaled by how much larger the input
  is). A hang is caught by `faulthandler.dump_traceback_later`, which ends the process with every thread's stack
  after HANG_SECONDS.
- `memory` (deep): the tracemalloc peak passed 64 MB + 20 x the input's size.
- `silent`: from a fixture with findings, a type, byte or XML mutation read as a complete report (`may_close_old`)
  with fewer findings than the clean fixture. That report would close findings it no longer names. The one
  exception is a tool's documented clean form (`DOCUMENTED_CLEAN_FORMS`); deleting, emptying or repeating a part
  of a report makes another valid report, so those mutators are held to the other oracles only.
- `bom` (PARSE-09 part 2): a UTF-8 BOM in front of a text fixture was refused, or read as something else (a
  Trufflehog report lost the finding on its first line). RFC 8259 lets a reader ignore it, so it has to read as
  the fixture does: the same number of findings, and the same authority to close.
"""
import argparse
import faulthandler
import io
import json
import os
import random
import re
import struct
import sys
import time
import traceback
import tracemalloc
import zipfile
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers import ParseError, _predefined_parsers  # noqa: E402
from tests import parser_fixtures as fx  # noqa: E402

#: The eight parsers PARSE-05 took over, by the keys whose fixtures they read. SARIF and Semgrep are one parser
#: with two fixture directories.
LEGACY_KEYS = ('Trivy Scan', 'Snyk Scan', 'SARIF', 'Semgrep', 'Fortify Scan', 'Dependency Check Scan',
               'CycloneDX SBOM', 'Gitleaks Scan', 'Trufflehog Scan', 'OSV Scan')

#: DAST-08/DAST-19 (2026-10-25): the ZAP parser moved from a whole-document ElementTree read to the streamed,
#: single-pass `iter_xml` reader, with a new identity, site-wide grouping and tool-meta suppression. Its fixtures
#: (with the baseline-shaped `findings-baseline-shape.xml`) run through the smoke tier from
#: `tests/test_dast_08_zap_identity.py`. Kept apart from LEGACY_KEYS, which names PARSE-05's eight parsers and whose
#: smoke test counts exactly those.
DAST_08_KEYS = ('ZAP Scan',)

DEFAULT_SEED = 20260930
SEED_ENV = 'PARSER_FUZZ_SEED'
DEEP_ENV = 'PARSER_FUZZ_DEEP'

#: What a `type` mutation puts at a path (the planner's probe used the first five).
WRONG_TYPES = (5, 'text', {'k': 'v'}, [1, 'x'], None)
#: The two calendar edges (year 1 and year 9999 with an offset that carries a date past the end of its range) are
#: in the date-bearing tables: `parse_datetime`, `iso_utc` and `cwe_ids` read them without raising (PARSE-DIGITS
#: follow-up).
DATE_EDGES = ('0001-01-01T00:00:00+05:00', '9999-12-31T23:59:59-05:00')
DEEP_WRONG_TYPES = WRONG_TYPES + (True, 1.5, -1, '', {}, []) + DATE_EDGES
#: `xml-text` values: what a number or a name reads as when it is not one.
XML_TEXT_VALUES = ('text', '', '-1', '1e400', 'NaN') + DATE_EDGES
#: 64 KB strings (`long`); the last two are what the planner's probe found quadratic. `'9'` is a 64 KB number:
#: `int()` raises ValueError past 4300 digits (PARSE-DIGITS).
LONG_UNITS = ('a', '#', '<Paragraph>', ' ', 'sg.run/pro? ', '9')
LONG_BYTES = 64 * 1024

HANG_SECONDS = 60
#: A `duplicate` case repeats an item at most until it adds this many bytes: repeating a whole SARIF run 200
#: times would make a 350 MB input, which measures the machine rather than the parser.
DUPLICATE_BUDGET = 2 * 1024 * 1024
MIN_SLOW_SECONDS = 2.0
SLOW_FACTOR = 20
#: A case over its time limit is parsed this many more times and judged on its fastest parse. A stall of the
#: machine (a busy full-suite run, a collector pause) does not repeat; a slow path in a parser does.
SLOW_RETRIES = 2
MEMORY_FLOOR = 64 * 1024 * 1024
MEMORY_FACTOR = 20

#: Mutators whose result may not read as "complete with fewer findings" (the `silent` oracle).
SILENT_CHECKED = frozenset({'type', 'utf8', 'nul', 'truncate', 'bom', 'crlf', 'xml-unclosed', 'xml-xxe',
                            'xml-laughs', 'xml-text', 'zip-truncated', 'zip-renamed', 'zip-bomb', 'zip-inner'})

#: Trivy result arrays that are findings. Trivy wrote `"Vulnerabilities": null` for a clean target before its
#: arrays were `omitempty`, and writes `"Results": null` for a clean scan: both mean "nothing found".
_TRIVY_FINDING_ARRAYS = ('Vulnerabilities', 'Misconfigurations', 'Secrets', 'Licenses')


def _trivy_clean_form(case):
    """`null` where Trivy documents it for "nothing found": the whole `Results`, or one result's finding array."""
    if case.mutator != 'type' or case.value != 'None':
        return False
    path = case.path
    return path == ('Results',) or (len(path) == 3 and path[0] == 'Results' and path[2] in _TRIVY_FINDING_ARRAYS)


#: Per parser key: the mutations that produce the tool's own documented clean form, which is complete and may
#: well have fewer findings than the fixture. Nothing else is excused from the `silent` oracle.
DOCUMENTED_CLEAN_FORMS = {'Trivy Scan': _trivy_clean_form}


def seed_from_env(default=DEFAULT_SEED):
    value = os.environ.get(SEED_ENV, '').strip()
    return int(value) if value else default


@dataclass(frozen=True)
class Tier:
    name: str
    max_paths: int | None       # JSON paths sampled per fixture; None for every path
    wrong_types: tuple
    list_items: int             # list items walked per list (plus the last one in deep)
    duplicate_times: int
    xml_text_elements: int
    deep: bool = False
    #: Fixtures larger than this get `large_max_paths` paths instead (a real sample of a megabyte or more).
    large_fixture_bytes: int | None = None
    large_max_paths: int | None = None


#: Every fixture, 40 sampled paths each (8 for one over 64 KB): a few seconds for every suite.
SMOKE = Tier('smoke', max_paths=40, wrong_types=WRONG_TYPES, list_items=2, duplicate_times=2,
             xml_text_elements=6, large_fixture_bytes=64 * 1024, large_max_paths=8)
DEEP = Tier('deep', max_paths=None, wrong_types=DEEP_WRONG_TYPES, list_items=2, duplicate_times=200,
            xml_text_elements=40, deep=True)


@dataclass(frozen=True)
class Case:
    key: str
    fixture: str
    mutator: str
    where: str
    value: str
    seed: int
    payload: bytes = field(repr=False, compare=False)
    path: tuple = field(default=(), repr=False, compare=False)
    #: The mutation does not change what the report says (a BOM in front of a text report): it has to read as the
    #: clean fixture does (oracle `bom`).
    reads_as_clean: bool = field(default=False, repr=False, compare=False)

    def label(self):
        return (f'{self.key} / {self.fixture} / {self.mutator} / {self.where} / {self.value} / '
                f'seed={self.seed}')


@dataclass(frozen=True)
class Failure:
    case: Case
    oracle: str
    detail: str
    klass: tuple

    def line(self):
        return f'[{self.oracle}] {self.detail} <- {self.case.label()}'


@dataclass
class Baseline:
    seconds: float
    findings: int
    may_close_old: bool
    size: int = 0


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------

def fixture_format(raw: bytes) -> str:
    if raw[:4] == b'PK\x03\x04':
        return 'zip'
    text = raw.decode('utf-8', errors='replace').lstrip('﻿ \t\r\n')
    if text.startswith('<'):
        return 'xml'
    try:
        json.loads(text)
        return 'json'
    except ValueError:
        pass
    lines = [line for line in text.splitlines() if line.strip()]
    try:
        if lines and all(isinstance(json.loads(line), dict) for line in lines):
            return 'ndjson'
    except ValueError:
        pass
    return 'other'


def corpus(keys, tier):
    """(key, fixture, raw bytes) for every fixture of `keys`."""
    for key in keys:
        for name in fx.fixture_files(key):
            yield key, name, fx.read_fixture(key, name)


def _max_paths(tier, raw):
    if tier.large_fixture_bytes is not None and len(raw) > tier.large_fixture_bytes:
        return tier.large_max_paths
    return tier.max_paths


# ---------------------------------------------------------------------------
# JSON mutators
# ---------------------------------------------------------------------------

def _list_indexes(length, items, deep):
    indexes = list(range(min(items, length)))
    if deep and length > items:
        indexes.append(length - 1)
    return indexes


def json_paths(node, items=2, deep=False, prefix=()):
    """Every path into `node`, walking the first `items` items of each list (and the last one in deep)."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield prefix + (key,)
            yield from json_paths(value, items, deep, prefix + (key,))
    elif isinstance(node, list):
        for index in _list_indexes(len(node), items, deep):
            yield prefix + (index,)
            yield from json_paths(node[index], items, deep, prefix + (index,))


def path_text(path) -> str:
    out = ''
    for step in path:
        out += f'[{step}]' if isinstance(step, int) else (f'.{step}' if out else str(step))
    return out or '(root)'


def _parent(doc, path):
    target = doc
    for step in path[:-1]:
        target = target[step]
    return target


class _Doc:
    """A parsed JSON or NDJSON fixture that is mutated in place, serialised, and put back."""

    def __init__(self, raw, kind):
        self.kind = kind
        text = raw.decode('utf-8')
        if kind == 'json':
            self.doc = json.loads(text)
        else:
            self.doc = [json.loads(line) for line in text.splitlines() if line.strip()]

    def dumps(self) -> bytes:
        if self.kind == 'json':
            return json.dumps(self.doc).encode('utf-8')
        return ('\n'.join(json.dumps(item) for item in self.doc) + '\n').encode('utf-8')

    def with_value(self, path, value) -> bytes:
        parent = _parent(self.doc, path)
        old = parent[path[-1]]
        parent[path[-1]] = value
        try:
            return self.dumps()
        finally:
            parent[path[-1]] = old

    def without(self, path) -> bytes:
        parent = _parent(self.doc, path)
        step = path[-1]
        if isinstance(parent, list):
            old = parent.pop(step)
            try:
                return self.dumps()
            finally:
                parent.insert(step, old)
        items = list(parent.items())
        del parent[step]
        try:
            return self.dumps()
        finally:
            parent.clear()
            parent.update(items)

    def with_repeated(self, path, times) -> bytes:
        parent = _parent(self.doc, path)
        step = path[-1]
        item = parent[step]
        for _ in range(times):
            parent.insert(step, item)
        try:
            return self.dumps()
        finally:
            del parent[step:step + times]


def _deep_value(depth):
    value = 'x'
    for _ in range(depth):
        value = [value]
    return value


def json_cases(key, name, raw, kind, tier, rng, seed):
    doc = _Doc(raw, kind)
    paths = list(json_paths(doc.doc, tier.list_items, tier.deep))
    max_paths = _max_paths(tier, raw)
    if max_paths is not None and len(paths) > max_paths:
        paths = rng.sample(paths, max_paths)

    def case(mutator, path, value, payload):
        return Case(key, name, mutator, path_text(path), value, seed, payload, tuple(path))

    for path in paths:
        parent = _parent(doc.doc, path)
        original = parent[path[-1]]
        for value in tier.wrong_types:
            mutator = 'empty' if (not value and type(value) is type(original)
                                  and isinstance(value, (list, dict, str))) else 'type'
            yield case(mutator, path, repr(value), doc.with_value(path, value))
        yield case('delete', path, '-', doc.without(path))
        if isinstance(parent, list):
            item_size = len(json.dumps(original))
            times = max(1, min(tier.duplicate_times, DUPLICATE_BUDGET // max(item_size, 1)))
            yield case('duplicate', path, f'x{times}', doc.with_repeated(path, times))
        if tier.deep:
            if isinstance(original, str):
                for unit in LONG_UNITS:
                    long_value = (unit * (LONG_BYTES // len(unit) + 1))[:LONG_BYTES]
                    yield case('long', path, f'{unit!r}x{LONG_BYTES}', doc.with_value(path, long_value))
            if isinstance(original, (list, dict)):
                yield case('deep', path, 'nested x500', doc.with_value(path, _deep_value(500)))


# ---------------------------------------------------------------------------
# Byte, XML and ZIP mutators
# ---------------------------------------------------------------------------

_STRING_OPEN = re.compile(rb'":\s*"|>(?=[^<\s])')


def byte_cases(key, name, raw, kind, tier, rng, seed):
    def case(mutator, where, value, payload):
        return Case(key, name, mutator, where, value, seed, payload)

    if not raw:
        return
    if kind != 'zip':
        opens = [m.end() for m in _STRING_OPEN.finditer(raw)]
        if opens:
            for at in sorted(rng.sample(opens, min(len(opens), 2 if not tier.deep else 6))):
                yield case('utf8', f'offset {at}', r"b'\xff'", raw[:at] + b'\xff' + raw[at:])
    at = rng.randrange(len(raw))
    yield case('nul', f'offset {at}', r"b'\x00'", raw[:at] + b'\x00' + raw[at:])
    for _ in range(1 if not tier.deep else 4):
        at = rng.randrange(len(raw))
        yield case('truncate', f'offset {at}', f'{at} of {len(raw)} bytes', raw[:at])
    yield Case(key, name, 'bom', 'offset 0', r"b'\xef\xbb\xbf'", seed, b'\xef\xbb\xbf' + raw,
               reads_as_clean=kind != 'zip')
    if b'\n' in raw:
        yield case('crlf', 'every line end', r"b'\r\n'", raw.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))


_CLOSING_TAG = re.compile(rb'</[A-Za-z][^>]*>')
_TEXT_NODE = re.compile(rb'>([^<>]*[^<>\s][^<>]*)<')
_ATTRIBUTE = re.compile(rb'\s[A-Za-z_][\w.:-]*="([^"]*)"')
_XML_DECL = re.compile(rb'^\s*<\?xml[^>]*\?>')
_ROOT_TAG = re.compile(rb'<([A-Za-z_][\w.:-]*)')
_XML_ESCAPE = {ord('&'): '&amp;', ord('<'): '&lt;', ord('>'): '&gt;', ord('"'): '&quot;'}


def _after_declaration(raw):
    m = _XML_DECL.match(raw)
    return m.end() if m else 0


def _with_doctype(raw, internal_subset, reference):
    """`raw` with a DOCTYPE after its XML declaration and `reference` as the first text of its root element."""
    at = _after_declaration(raw)
    root = _ROOT_TAG.search(raw, at)
    if not root:
        return None
    doctype = b'<!DOCTYPE ' + root.group(1) + b' [' + internal_subset + b']>'
    body = raw[at:]
    close = body.index(b'>', root.start() - at) + 1
    return raw[:at] + doctype + body[:close] + reference + body[close:]


_XXE = b'<!ENTITY xxe SYSTEM "file:///etc/passwd">'
_LAUGHS = (b'<!ENTITY lol "lol">' + b''.join(
    b'<!ENTITY lol%d "%s">' % (i, (b'&lol%d;' % (i - 1) if i > 1 else b'&lol;') * 10) for i in range(1, 10)))


def xml_cases(key, name, raw, tier, rng, seed, mutator_prefix='xml'):
    def case(mutator, where, value, payload):
        return Case(key, name, mutator, where, value, seed, payload)

    closings = list(_CLOSING_TAG.finditer(raw))
    for m in sorted(rng.sample(closings, min(len(closings), 2 if not tier.deep else 8)), key=lambda m: m.start()):
        yield case(f'{mutator_prefix}-unclosed', f'offset {m.start()}', m.group(0).decode('utf-8', 'replace'),
                   raw[:m.start()] + raw[m.end():])
    xxe = _with_doctype(raw, _XXE, b'&xxe;')
    if xxe is not None:
        yield case(f'{mutator_prefix}-xxe', 'DOCTYPE', 'SYSTEM file:///etc/passwd', xxe)
    laughs = _with_doctype(raw, _LAUGHS, b'&lol9;')
    if laughs is not None:
        yield case(f'{mutator_prefix}-laughs', 'DOCTYPE', '10^9 lol', laughs)
    spans = [(m.start(1), m.end(1)) for m in _TEXT_NODE.finditer(raw)]
    spans += [(m.start(1), m.end(1)) for m in _ATTRIBUTE.finditer(raw)]
    spans.sort()
    for start, end in sorted(rng.sample(spans, min(len(spans), tier.xml_text_elements))):
        value = rng.choice(XML_TEXT_VALUES)
        yield case(f'{mutator_prefix}-text', f'offset {start}', repr(value),
                   raw[:start] + value.encode('utf-8') + raw[end:])
    if tier.deep and b'<Abstract>' in raw:
        for unit in ('<Paragraph>', '<AltParagraph>', '<Replace key="x"', '<IfDef var="x">', '<'):
            body = (unit * (LONG_BYTES // len(unit) + 1))[:LONG_BYTES].translate(_XML_ESCAPE).encode('utf-8')
            at = raw.index(b'<Abstract>') + len(b'<Abstract>')
            yield case(f'{mutator_prefix}-long', 'first <Abstract>', f'{unit!r}x{LONG_BYTES // len(unit)}',
                       raw[:at] + body + raw[at:])


def _rezip(infos_and_data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, data in infos_and_data:
            zf.writestr(name, data)
    return out.getvalue()


def _patch_central_sizes(archive: bytes, member: str, file_size: int) -> bytes:
    """`archive` with `member`'s uncompressed size in the central directory set to `file_size`."""
    data = bytearray(archive)
    name = member.encode('utf-8')
    at = 0
    while True:
        at = data.find(b'PK\x01\x02', at)
        if at < 0:
            raise ValueError(f'{member} not in the central directory')
        name_len = struct.unpack_from('<H', data, at + 28)[0]
        if bytes(data[at + 46:at + 46 + name_len]) == name:
            struct.pack_into('<I', data, at + 24, file_size)
            return bytes(data)
        at += 4


def zip_cases(key, name, raw, tier, rng, seed):
    def case(mutator, where, value, payload):
        return Case(key, name, mutator, where, value, seed, payload)

    at = rng.randrange(len(raw))
    yield case('zip-truncated', f'offset {at}', f'{at} of {len(raw)} bytes', raw[:at])
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        members = [(info.filename, zf.read(info)) for info in zf.infolist()]
    fvdl = next((n for n, _ in members if n.endswith('.fvdl')), None)
    if fvdl is None:
        return
    renamed = fvdl[:-len('.fvdl')] + '-renamed.xml'
    yield case('zip-renamed', fvdl, renamed, _rezip([(renamed if n == fvdl else n, d) for n, d in members]))
    # A central directory that claims 3 GiB for the FVDL: the parser must refuse before it reads (K5).
    yield case('zip-bomb', fvdl, 'declared 3 GiB', _patch_central_sizes(_rezip(members), fvdl, 3 * 1024 ** 3))
    # And one that claims less than the member holds: the read stops at the claim, and the CRC fails.
    small = _rezip(members)
    real = dict(members)[fvdl]
    yield case('zip-bomb', fvdl, f'declared {len(real) // 2} of {len(real)} bytes',
               _patch_central_sizes(small, fvdl, len(real) // 2))
    if tier.deep:
        inner = dict(members)[fvdl]
        for mutated in xml_cases(key, name, inner, tier, rng, seed, mutator_prefix='zip-inner'):
            payload = _rezip([(n, mutated.payload if n == fvdl else d) for n, d in members])
            yield Case(key, name, 'zip-inner', f'{fvdl}: {mutated.mutator} {mutated.where}', mutated.value, seed,
                       payload)


def cases_for(key, name, raw, tier, seed):
    """Every case one fixture gives in `tier`, in a fixed order for one seed."""
    rng = random.Random(f'{seed}|{key}|{name}')
    kind = fixture_format(raw)
    if kind in ('json', 'ndjson'):
        yield from json_cases(key, name, raw, kind, tier, rng, seed)
    if kind == 'xml':
        yield from xml_cases(key, name, raw, tier, rng, seed)
    if kind == 'zip':
        yield from zip_cases(key, name, raw, tier, rng, seed)
    yield from byte_cases(key, name, raw, kind, tier, rng, seed)


# ---------------------------------------------------------------------------
# Running and judging
# ---------------------------------------------------------------------------

def _crash_site(exc) -> str:
    """module.function of the innermost frame inside services/parsers (where the parser let it through)."""
    frames = traceback.extract_tb(exc.__traceback__)
    inside = [f for f in frames if f'{os.sep}services{os.sep}parsers{os.sep}' in f.filename]
    frame = (inside or frames or [None])[-1]
    if frame is None:
        return '?'
    return f'{os.path.splitext(os.path.basename(frame.filename))[0]}.{frame.name}'


def _parse(parser_factory, payload, filename, measure_memory):
    """(result or None, exception or None, seconds, peak bytes or None)."""
    parser = parser_factory()
    if measure_memory:
        tracemalloc.start()
    start = time.perf_counter()
    try:
        return parser.parse_report(io.BytesIO(payload), filename), None, time.perf_counter() - start, \
            (tracemalloc.get_traced_memory()[1] if measure_memory else None)
    except ParseError:
        return None, None, time.perf_counter() - start, \
            (tracemalloc.get_traced_memory()[1] if measure_memory else None)
    except Exception as exc:  # noqa: BLE001 - naming what escaped is the point
        return None, exc, time.perf_counter() - start, None
    finally:
        if measure_memory:
            tracemalloc.stop()


def baseline(parser_factory, raw, filename, measure_memory=False) -> Baseline:
    """The clean fixture: its findings, and the faster of two timed parses."""
    first, exc, seconds, _ = _parse(parser_factory, raw, filename, measure_memory)
    if exc is not None:
        raise AssertionError(f'{filename}: the clean fixture itself raised {type(exc).__name__}: {exc}')
    _, _, again, _ = _parse(parser_factory, raw, filename, measure_memory)
    findings = len(first.findings) if first is not None else 0
    return Baseline(min(seconds, again), findings, bool(first is not None and first.may_close_old), len(raw))


def judge(case, parser_factory, base, *, measure_memory=False, min_seconds=MIN_SLOW_SECONDS,
          slow_factor=SLOW_FACTOR, allowed=None):
    """The failures of one case against its fixture's baseline."""
    result, exc, seconds, peak = _parse(parser_factory, case.payload, case.fixture, measure_memory)
    failures = []
    if exc is not None:
        where = _crash_site(exc)
        failures.append(Failure(case, 'crash', f'{type(exc).__name__} in {where}: {str(exc)[:80]}',
                                (case.key, 'crash', f'{type(exc).__name__} in {where}')))
        return failures
    if case.reads_as_clean and (result is None
                                or (len(result.findings), result.may_close_old) != (base.findings, base.may_close_old)):
        read = 'refused' if result is None else f'{len(result.findings)} findings, may_close_old={result.may_close_old}'
        failures.append(Failure(case, 'bom', f'reads as {read}; the report without it reads as {base.findings} '
                                f'findings, may_close_old={base.may_close_old}',
                                (case.key, 'bom', 'refused' if result is None else 'read differently')))
    # A parser is linear in its input: a case that repeats a list item 200 times may take 200 times as long.
    limit = max(min_seconds, slow_factor * base.seconds * max(1.0, len(case.payload) / max(base.size, 1)))
    for _ in range(SLOW_RETRIES if seconds > limit else 0):
        seconds = min(seconds, _parse(parser_factory, case.payload, case.fixture, False)[2])
        if seconds <= limit:
            break
    if seconds > limit:
        failures.append(Failure(case, 'slow', f'{seconds:.2f} s (limit {limit:.2f} s)',
                                (case.key, 'slow', case.mutator)))
    if measure_memory and peak is not None and peak > MEMORY_FLOOR + MEMORY_FACTOR * len(case.payload):
        failures.append(Failure(case, 'memory', f'peak {peak / 2 ** 20:.1f} MiB for {len(case.payload)} bytes',
                                (case.key, 'memory', case.mutator)))
    if (result is not None and case.mutator in SILENT_CHECKED and base.findings and result.may_close_old
            and len(result.findings) < base.findings and not (allowed and allowed(case))):
        failures.append(Failure(case, 'silent',
                                f'complete with {len(result.findings)} of {base.findings} findings',
                                (case.key, 'silent', case.mutator)))
    return failures


@dataclass
class Report:
    tier: str
    seed: int
    cases: int = 0
    failures: list = field(default_factory=list)
    seconds: float = 0.0
    per_key: dict = field(default_factory=dict)

    def classes(self) -> dict:
        """{class: [failures]} in first-seen order."""
        out = {}
        for failure in self.failures:
            out.setdefault(failure.klass, []).append(failure)
        return out

    def summary(self, examples=1) -> str:
        lines = [f'{self.tier} tier, seed {self.seed}: {self.cases} cases, {len(self.failures)} failures in '
                 f'{len(self.classes())} classes, {self.seconds:.1f} s']
        for key, (cases, failures) in self.per_key.items():
            lines.append(f'  {key}: {cases} cases, {failures} failures')
        for klass, failures in self.classes().items():
            lines.append(f'  {klass}: {len(failures)}')
            for failure in failures[:examples]:
                lines.append(f'      {failure.line()}')
        return '\n'.join(lines)


def run(keys=LEGACY_KEYS, tier=SMOKE, seed=None, *, parsers=None, hang_seconds=HANG_SECONDS, fixtures=None,
        min_seconds=MIN_SLOW_SECONDS, measure_memory=None) -> Report:
    """Every case of `tier` for `keys`, judged. `parsers` maps a key to a parser factory (tests pass fakes);
    `fixtures` replaces the fixture corpus with (key, name, raw) triples."""
    seed = seed_from_env() if seed is None else seed
    measure_memory = tier.deep if measure_memory is None else measure_memory
    factories = parsers or {key: (lambda key=key: _predefined_parsers()[key]) for key in keys}
    report = Report(tier.name, seed)
    started = time.perf_counter()
    source = fixtures if fixtures is not None else corpus(keys, tier)
    for key, name, raw in source:
        factory = factories[key]
        base = baseline(factory, raw, name, measure_memory)
        kind = fixture_format(raw)
        if kind in ('json', 'ndjson'):
            # The JSON cases are re-serialised; that alone must not change what the fixture reads as.
            again = baseline(factory, _Doc(raw, kind).dumps(), name, measure_memory)
            if (again.findings, again.may_close_old) != (base.findings, base.may_close_old):
                raise AssertionError(f'{key}/{name}: re-serialising the fixture changed its result')
        cases = failures = 0
        for case in cases_for(key, name, raw, tier, seed):
            if hang_seconds:
                faulthandler.dump_traceback_later(hang_seconds, exit=True)
            try:
                found = judge(case, factory, base, measure_memory=measure_memory, min_seconds=min_seconds,
                              allowed=DOCUMENTED_CLEAN_FORMS.get(key))
            finally:
                if hang_seconds:
                    faulthandler.cancel_dump_traceback_later()
            cases += 1
            failures += len(found)
            report.failures.extend(found)
        report.cases += cases
        total_cases, total_failures = report.per_key.get(key, (0, 0))
        report.per_key[key] = (total_cases + cases, total_failures + failures)
    report.seconds = time.perf_counter() - started
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description='PARSE-09 legacy parser fuzzer')
    parser.add_argument('--tier', choices=('smoke', 'deep'), default='smoke')
    parser.add_argument('--seed', type=int, default=None)
    parser.add_argument('--keys', nargs='*', default=list(LEGACY_KEYS))
    parser.add_argument('--examples', type=int, default=1)
    args = parser.parse_args(argv)
    import logging
    logging.disable(logging.CRITICAL)
    report = run(args.keys, DEEP if args.tier == 'deep' else SMOKE, args.seed)
    print(report.summary(args.examples))
    return 1 if report.failures else 0


if __name__ == '__main__':
    sys.exit(main())
