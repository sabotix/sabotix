"""PARSE-10, part 1: the parsers' identity lock.

A reimport recognises a finding it already holds by `unique_id_from_tool`, then by `hash_code`, then by the legacy
v1 hash (`services/dedup_service.py`, `services/import_service.py`). Whatever a parser puts into those, it has to put
again tomorrow. When a parser gives the same finding another identity, the next reimport stores it as a new finding
(a duplicate of the open one) and closes the old one as "not seen any more", in every stream of that scanner in
production. The parsers are about to be refactored (PARSE-10 parts 2 and 3) and extended (PARSE-08, 09, 11, 12, 13);
this module is what says, byte for byte, whether an identity moved.

What is locked
--------------
Every report under `tests/fixtures/parsers/<catalog name>/` and every custom-parser case under
`tests/fixtures/parsers-universal/<case>/` (a `definition.json` plus its report), parsed the way an import parses
it (`parse_report`), hashed the way an import hashes it (`DedupService.compute_hash` with the parser key's hash
fields, the legacy v1 hash, `sast_identity`). Per fixture the lock file holds:

* `input_sha256`: the bytes of the report (and of the definition). It tells a fixture that was edited from a parser
  that changed.
* `findings` and `rows_sha256`: the number of findings and the SHA-256 over EVERY finding's full row. The full row
  is the plan's field list (PARSE-10, K2(a)): `unique_id_from_tool`, `hash_code`, the v1 `legacy_hash_code`,
  `sast_identity`, the normalised inputs of the hash, `title`, `severity`, `cve`, `advisory_id`, `cwe`,
  `component_name`, `component_version`, `file_path`, `line`, the `tags` (in the order the parser emits them: that
  is the stored list), `ecosystem`, `purl_namespace`, `endpoint_method` and `endpoint_param`. The rows are sorted,
  so the order a parser emits the FINDINGS in is not locked (it is not identity) while every value in them is. The
  fields a row leaves out are in `NOT_LOCKED_FIELDS`, each with its reason; a new `ParsedFinding` field has to join
  one list or the other.
* `rows`: what a reviewer reads in a diff, one finding per line: `uid`, `hash_code`, `hash_inputs` (the parts the
  hash was built from, as it saw them: lowercased, `__null__` for empty, the advisory for Dependency-Check's `cve`
  slot), and `row`, the first 16 hex digits of the full row's SHA-256, which moves whenever any other locked field
  of that finding moves. A fixture with more than `SAMPLE_LIMIT` findings lists a bounded, deterministic sample (the
  findings with the smallest SHA-256 of their uid, so the sample does not shuffle when another finding comes or
  goes). `rows_sha256` still covers all of them: the sample is for reading, not for locking.

The `parsers` section records, for every key in the parser registry, its class, the fixtures it reads and the hash
fields it hashes with (current and legacy), so a re-pointed key or a changed field list shows up as such.

A test that fails here is a test doing its job: see `test_parser_identity_lock.py`, which also checks that every
registry key has a fixture in the lock (or is listed in `NO_FIXTURE` with a reason), that the lock really turns red
for a change in any parser, and that the identities do not depend on the interpreter's hash seed.

Commands (from the repository root)::

    python -m tests.parser_identity_lock              # compare; exit 1 and say what moved
    python -m tests.parser_identity_lock --write      # regenerate: an APPROVED identity change only
    python -m tests.parser_identity_lock --dump FILE  # every recomputed row, one JSON line each, for `diff`
    python -m tests.parser_identity_lock --dump FILE --examples .examples   # ... and the real reports kept there

To find out exactly which finding moved, dump at the base commit and at the changed one and `diff` the two files.
The real reports in `.examples/` (Trivy, Dependency-Check, two Fortify FPR files; the directory exists in the private
tree only, and `--examples` takes any directory that holds reports named the same way) are not fixtures and their rows are
never written into the lock file; the dump with `--examples` is how a refactor shows it left them alone: make the
dump before and after, keep both files outside the repository, and compare the two SHA-256 values `--dump` prints.
"""
import argparse
import hashlib
import io
import json
import os
import sys
import tempfile
import types
from collections import Counter, namedtuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tests import parser_fixtures as fx  # noqa: E402

FIXTURES_DIR = os.path.dirname(fx.FIXTURE_ROOT)
GOLDEN_PATH = os.path.join(FIXTURES_DIR, 'parser_identity_lock.json')

#: Custom ("universal") parser cases: `<case>/definition.json` beside one report file. The parser reads its mapping
#: from a database row; the definition file is that row's content.
UNIVERSAL_ROOT = os.path.join(FIXTURES_DIR, 'parsers-universal')
DEFINITION_FILE = 'definition.json'
UNIVERSAL_PREFIX = 'universal'
#: The report formats `UniversalParser.parse` reads; the lock needs a case for each.
UNIVERSAL_FORMATS = ('csv', 'json', 'xml')

#: Which parser reads which real report in `.examples/` (name, or suffix when it starts with a dot).
EXAMPLE_PARSERS = (('trivy-report.json', 'Trivy Scan'), ('dependency-check-report.json', 'Dependency Check Scan'),
                   ('.fpr', 'Fortify Scan'))

FORMAT = 1

#: Findings listed per fixture in the lock file. Bigger reports list a deterministic sample and lock the rest by
#: `rows_sha256` alone (the Semgrep benchmark report alone has 1768 findings).
SAMPLE_LIMIT = 20

#: `ParsedFinding` fields whose value goes into the full row as it is.
ROW_FIELDS = ('title', 'severity', 'cve', 'advisory_id', 'cwe', 'component_name', 'component_version', 'file_path',
              'line', 'ecosystem', 'purl_namespace', 'endpoint_method', 'endpoint_param')

#: The other `ParsedFinding` fields that are in the row (`unique_id_from_tool` as `uid`, the tags as they are).
ROW_FIELDS_OTHER = ('unique_id_from_tool', 'sast_identity', 'tags')

#: `ParsedFinding` fields the row leaves out, and why. A field added to `ParsedFinding` must be locked or be listed
#: here with its reason: nobody decides by accident that a new stored value is not worth locking.
NOT_LOCKED_FIELDS = {
    'description': 'free text built from the report; an import rewrites it on every reimport; not used to match a finding',
    'mitigation': 'free text from the report; an import rewrites it on every reimport; not used to match a finding',
    'steps_to_reproduce': 'free text from the report; not identity',
    'refs': 'links from the report; an import rewrites them on every reimport; not used to match a finding',
    'cvssv3_score': 'a score the report states; not identity (the per-parser tests assert it where it matters)',
    'license_category': "licence findings only (Trivy states it); an import rewrites it on reimport, not identity",
    'license_confidence': 'licence findings only (Trivy states it); an import rewrites it on reimport, not identity',
    'license_name': 'licence findings only (Trivy `Name`, LIC-01); the licence is already in unique_id_from_tool and the '
                    'title; an import rewrites it on reimport, not identity',
    'dast_evidence': 'request and response evidence; an import rewrites it on every reimport, not identity',
    'verified': "the scanner's own confirmation (Trufflehog), not identity",
    'cve_record': 'what the report says about the CVE for n_cve_source_record (CVP-04); never part of dedup',
    'scanner_severity': 'only Dependency-Check sets it (BUG-06): the import compares it with `severity` to tell its own '
                        'correction from a rescore. Tested in test_bug_06_dependency_check_advisory_identity.py and '
                        'test_parse_05_legacy_severity.py; `severity` itself is locked',
    'previous_mapping_severity': 'the same BUG-06 input as scanner_severity; `severity` itself is locked',
    'suppression': 'state, not identity (PARSE-08): the SARIF suppression the import turns into a false positive; '
                   'no hash or dedup field reads it. Tested in test_parse_08_sarif_suppressions.py',
    'os_family': 'ADV-23: the system an OS package came from; state an import rewrites, never part of dedup. Tested in '
                 'test_adv_23_os_identity.py',
    'os_release': 'ADV-23: the release of that system; state an import rewrites, never part of dedup',
    'vendor_fix_status': "ADV-23: the distribution's fix status (Trivy `Status`, Grype fix state); state an import "
                         'rewrites, never part of dedup',
    'scanner_evidence': 'how the scanner matched (Dependency-Check CPE, confidence, matched NVD entry, vulnerability '
                        'source, OSS Index claim; CPE-02) or rated the finding (Fortify: Impact, Accuracy, '
                        'Confidence, Probability, likelihood and InstanceSeverity under `fortify`); evidence only, '
                        'no hash, dedup or tag reads it; `severity` itself is locked. Tested in '
                        'test_cpe_02_dc_evidence.py and test_parse_05_legacy_severity.py (KnownFortify)',
}

#: Deliberate identity moves this lock was regenerated for, newest first: (parser key, part, what moved). A record,
#: not a switch: nothing reads it. The plan of each part carries its production effect.
#:
#: - ZAP Scan, DAST-08 + DAST-19 (owner answer Q3 a, internal plan DAST-REVIEW-1, 2026-10-25): the uid is
#:   `alert key (alertRef/pluginid, else the name) | URL without query | METHOD | param` instead of
#:   `alert name | URI with query | METHOD | param`; the hash fields are the uid alone (they were title, cwe,
#:   severity, file_path, method, param); site-wide header alerts are one finding per alert key, host and parameter
#:   at the host root; "ZAP is Out of Date" is no finding. One production event: the next ZAP import of a stream
#:   opens every finding once under its new uid and, when it may close, closes the old rows as not seen. The
#:   regeneration moved only the ZAP fixtures (and added `findings-baseline-shape.xml`).
#: - ZAP Scan, DAST-11 (owner answer Q5 a, same plan, 2026-10-25): `file_path` is masked at parse time: the query values
#:   of secret-named parameters (`password=ZAP`, `otuToken=...`) read `[masked]`. No uid and no hash moved (the identity
#:   is built from the raw report before the mask, and ZAP's hash is the uid alone); only the `file_path` rows and
#:   `rows_sha256` of the two ZAP fixtures that carry such a query changed.
DELIBERATE_MOVES = (
    ('ZAP Scan', 'DAST-11', 'file_path: query values of secret-named parameters masked; uid and hash unchanged'),
    ('ZAP Scan', 'DAST-08/DAST-19', 'uid: plugin id and URL without query; hash: uid only; site-wide alerts per host'),
)

#: Registry keys with no report fixture, each with the reason. Empty: every key has one. A key listed here must
#: really have none and must give a reason; the moment it gets a fixture the test asks for the entry to go, so the
#: list can only shrink.
NO_FIXTURE = {}

ABOUT = ('PARSE-10 identity lock. Written by `python -m tests.parser_identity_lock --write`, never by hand. A change '
         'here is a change to what a parser calls the same finding, a production data event (duplicates and closes '
         'on reimport): read tests/parser_identity_lock.py before regenerating it.')

#: How much of a long value a failure message shows.
_SHOW = 70


# ---------------------------------------------------------------------------
# Fixtures on disk
# ---------------------------------------------------------------------------

def registry():
    """{parser key: parser instance}, built the way `get_parser` builds it: fresh, so no state leaks between parses."""
    from services.parsers import _predefined_parsers
    return _predefined_parsers()


def registry_keys():
    return sorted(registry())


def fixture_folders():
    """Directories under `tests/fixtures/parsers/`, by name."""
    return sorted(name for name in os.listdir(fx.FIXTURE_ROOT) if os.path.isdir(os.path.join(fx.FIXTURE_ROOT, name)))


def folder_of(key):
    """The fixture folder a parser key reads: its catalog name (an alias reads its scanner's folder)."""
    return fx.catalog_name(key)


def keys_by_folder(keys=None):
    groups = {}
    for key in (registry_keys() if keys is None else keys):
        groups.setdefault(folder_of(key), []).append(key)
    return {folder: sorted(names) for folder, names in groups.items()}


def fixture_name(folder, filename):
    return f'{folder}/{filename}'


def universal_cases():
    """[(case, directory, [report files])] for the custom-parser cases, sorted."""
    if not os.path.isdir(UNIVERSAL_ROOT):
        return []
    cases = []
    for case in sorted(os.listdir(UNIVERSAL_ROOT)):
        directory = os.path.join(UNIVERSAL_ROOT, case)
        if not os.path.isdir(directory):
            continue
        reports = sorted(name for name in os.listdir(directory)
                         if name != DEFINITION_FILE and not name.startswith('.') and not name.endswith(fx.NOT_REPORTS)
                         and os.path.isfile(os.path.join(directory, name)))
        cases.append((case, directory, reports))
    return cases


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------

def _dedup(session=None):
    from services.dedup_service import DedupService
    return DedupService(session)


def canonical_json(value):
    """One value as one line of JSON, the same on every machine (sorted keys, ASCII only)."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'))


def full_row(finding, key, dedup, fields):
    """Everything the lock holds about one finding; see the module docstring.

    `key` is the scan type an import would hash under (`identity_type`), `fields` the hash fields for it.
    """
    inputs = {name: dedup.normalize_field(name, dedup.identity_value(finding, name, key))
              for name in fields if name != 'unique_id_from_tool'}
    row = {
        'uid': finding.unique_id_from_tool,
        'hash_code': dedup.compute_hash(finding, key, fields=fields),
        'legacy_hash_code': dedup.compute_legacy_hash(finding, key),
        'sast_identity': finding.sast_identity,
        'hash_inputs': inputs,
        'tags': list(finding.tags),
    }
    for name in ROW_FIELDS:
        row[name] = getattr(finding, name)
    return row


def _sample(listed):
    """At most SAMPLE_LIMIT of the readable rows: those whose uid hashes smallest. Stable when others come or go."""
    if len(listed) <= SAMPLE_LIMIT:
        return listed
    ranked = sorted(listed, key=lambda r: (_sha256(str(r['uid']).encode('utf-8', 'backslashreplace')), r['row']))
    return ranked[:SAMPLE_LIMIT]


def build_entry(raw, findings, key, dedup, fields, result=None):
    """(lock entry, full rows as canonical JSON lines, sorted) for one parsed fixture.

    `result` is the parse's `ScanParseResult`: its `format_valid` and `scan_complete` are locked per fixture too, since
    they decide whether an import closes findings (PARSE-10 part 1b).
    """
    items = sorted(((row['uid'], canonical_json(row), row) for row in (full_row(f, key, dedup, fields)
                                                                       for f in findings)),
                   key=lambda item: (str(item[0]), item[1]))
    lines = [line for _uid, line, _row in items]
    listed = []
    for uid, line, row in items:
        readable = {'uid': uid, 'hash_code': row['hash_code'], 'row': _sha256(line.encode('ascii'))[:16]}
        if row['hash_inputs']:
            readable['hash_inputs'] = row['hash_inputs']
        listed.append(readable)
    entry = {
        'input_sha256': _sha256(raw),
        'findings': len(items),
        'rows_sha256': _sha256('\n'.join(lines).encode('ascii')),
        'sampled': len(items) > SAMPLE_LIMIT,
        'format_valid': None if result is None else result.format_valid,
        'scan_complete': None if result is None else result.scan_complete,
        'rows': sorted(_sample(listed), key=lambda r: (str(r['uid']), r['hash_code'], r['row'])),
    }
    return entry, lines


class _DefinitionSession:
    """Just enough of a database session for `DedupService.get_hash_fields` to find one custom parser definition."""

    def __init__(self, definition):
        self._definition = definition
        self._criteria = {}

    def query(self, _model):
        return self

    def filter_by(self, **criteria):
        self._criteria = criteria
        return self

    def first(self):
        wanted = self._criteria
        if wanted.get('name') == self._definition.name and wanted.get('is_active') is True:
            return self._definition
        return None


def _fixture_entry(folder, filename, key=None):
    """(entry, lines) for one registry fixture, parsed under `key` (default: the folder's own key).

    A parse that raises, or a report the parser now rejects, is an entry with an `error`: the test names the fixture
    instead of crashing, and `--write` refuses to lock it.
    """
    key = folder if key is None else key
    path = os.path.join(fx.FIXTURE_ROOT, folder, filename)
    with open(path, 'rb') as fh:
        raw = fh.read()
    try:
        parser = registry()[key]
        result = parser.parse_report(io.BytesIO(raw), filename)
        if result.format_valid is False:
            raise ValueError(f'rejected as not this scanner\'s report: {"; ".join(result.diagnostics)[:200]}')
        dedup = _dedup()
        entry, lines = build_entry(raw, result.findings, key, dedup, dedup.get_hash_fields(key), result)
        return entry, lines
    except Exception as exc:  # noqa: BLE001 - the point is to name the fixture and what escaped
        return {'input_sha256': _sha256(raw), 'error': f'{type(exc).__name__}: {str(exc)[:300]}'}, []


def _universal_entry(case, directory, report):
    with open(os.path.join(directory, DEFINITION_FILE), 'rb') as fh:
        definition_raw = fh.read()
    with open(os.path.join(directory, report), 'rb') as fh:
        raw = fh.read()
    both = _sha256(definition_raw + b'\0' + raw).encode('ascii')
    try:
        from services.parsers.universal import UniversalParser
        definition = types.SimpleNamespace(is_active=True, **json.loads(definition_raw))
        result = UniversalParser(definition).parse_report(io.BytesIO(raw), report)
        if result.format_valid is False:
            raise ValueError(f'rejected: {"; ".join(result.diagnostics)[:200]}')
        dedup = _dedup(_DefinitionSession(definition))
        fields = dedup.get_hash_fields(definition.name)
        entry, lines = build_entry(raw, result.findings, definition.name, dedup, fields, result)
        entry['input_sha256'] = both.decode('ascii')
        return entry, lines, fields, dedup.legacy_hash_fields(definition.name)
    except Exception as exc:  # noqa: BLE001
        return {'input_sha256': both.decode('ascii'), 'error': f'{type(exc).__name__}: {str(exc)[:300]}'}, [], [], []


def parser_table():
    """The `parsers` section: for every registry key, what it reads and how it hashes."""
    from services.dedup_service import DedupService
    dedup = _dedup()
    table = {}
    for key, parser in sorted(registry().items()):
        fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE.get(key)
        table[key] = {
            'class': f'{type(parser).__module__}.{type(parser).__qualname__}',
            'fixtures': folder_of(key),
            'hash_fields': list(fields) if fields is not None else None,
            'legacy_hash_fields': list(dedup.legacy_hash_fields(key)) if fields is not None else None,
        }
    return table


def collect(folders=None):
    """Parse the fixtures and build the lock: (golden, dump).

    `golden` is the lock file's content; `dump` maps each fixture to its full rows as canonical JSON lines, for
    `--dump` and for the file a failing test leaves behind. `folders` limits it to some registry folders (the lock
    test uses this to show that every parser is bitten); the custom-parser cases are then left out.
    """
    from services.dedup_service import DedupService
    fixtures, dump = {}, {}
    wanted = set(folders) if folders is not None else None
    for folder in fixture_folders():
        if wanted is not None and folder not in wanted:
            continue
        for filename in fx.fixture_files(folder):
            name = fixture_name(folder, filename)
            fixtures[name], dump[name] = _fixture_entry(folder, filename)
    parsers = parser_table()
    if wanted is None:
        for case, directory, reports in universal_cases():
            for report in reports:
                name = fixture_name(f'{UNIVERSAL_PREFIX}/{case}', report)
                entry, lines, fields, legacy = _universal_entry(case, directory, report)
                fixtures[name], dump[name] = entry, lines
                parsers[f'{UNIVERSAL_PREFIX}/{case}'] = {
                    'class': 'services.parsers.universal.UniversalParser',
                    'fixtures': f'parsers-universal/{case}',
                    'hash_fields': list(fields), 'legacy_hash_fields': list(legacy),
                }
    golden = {
        'about': ABOUT,
        'format': FORMAT,
        'hash_algorithm_version': DedupService.HASH_ALGORITHM_VERSION,
        'sample_limit': SAMPLE_LIMIT,
        'no_fixture': dict(sorted(NO_FIXTURE.items())),
        'parsers': parsers,
        'fixtures': fixtures,
    }
    return golden, dump


def example_key(filename):
    """The parser key a real report in `.examples/` belongs to, or None."""
    for needle, key in EXAMPLE_PARSERS:
        if filename == needle or (needle.startswith('.') and filename.lower().endswith(needle)):
            return key
    return None


def collect_examples(directory):
    """(dump, skipped) for the real reports in `directory`, by the same rows as the fixtures.

    For a before-and-after check of a refactor, never for the lock file: these are real reports, and a lock file
    would carry their paths and package names. A report the parser fails on is one error row.
    """
    dump, skipped = {}, []
    for filename in sorted(os.listdir(directory)):
        path = os.path.join(directory, filename)
        key = example_key(filename)
        if key is None or not os.path.isfile(path):
            skipped.append(filename)
            continue
        with open(path, 'rb') as fh:
            raw = fh.read()
        try:
            result = registry()[key].parse_report(io.BytesIO(raw), filename)
            if result.format_valid is False:
                raise ValueError(f'rejected: {"; ".join(result.diagnostics)[:200]}')
            dedup = _dedup()
            _entry, lines = build_entry(raw, result.findings, key, dedup, dedup.get_hash_fields(key), result)
        except Exception as exc:  # noqa: BLE001
            lines = [canonical_json({'error': f'{type(exc).__name__}: {str(exc)[:300]}'})]
        dump[f'examples/{filename}'] = lines
    return dump, skipped


# ---------------------------------------------------------------------------
# The lock file: one canonical text, read and written by the same code
# ---------------------------------------------------------------------------

def _compact(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(', ', ': '))


#: The lock file's top-level sections, in reading order: what it is, how it was made, the parsers, then the fixtures.
#: Every other dict is sorted by key.
_TOP_ORDER = ('about', 'format', 'hash_algorithm_version', 'sample_limit', 'no_fixture', 'parsers', 'fixtures')


def _render(value, depth=0):
    """Dicts expand one key per line; a list of dicts is one compact object per line; other lists stay on one line.

    That makes a diff of the lock one line per finding, and keeps the output a pure function of the data.
    """
    pad = '  ' * depth
    if isinstance(value, dict):
        if not value:
            return '{}'
        order = _TOP_ORDER if depth == 0 else ()
        keys = sorted(value, key=lambda k: (order.index(k) if k in order else len(order), k))
        body = [f'{pad}  {json.dumps(k, ensure_ascii=True)}: {_render(value[k], depth + 1)}' for k in keys]
        return '{\n' + ',\n'.join(body) + f'\n{pad}}}'
    if isinstance(value, list):
        if not value:
            return '[]'
        if all(isinstance(v, dict) for v in value):
            return '[\n' + ',\n'.join(f'{pad}  {_compact(v)}' for v in value) + f'\n{pad}]'
        return _compact(value)
    return json.dumps(value, ensure_ascii=True)


def render(golden):
    return _render(golden) + '\n'


def load_golden(path=None):
    with open(path or GOLDEN_PATH, encoding='utf-8') as fh:
        return json.load(fh)


def golden_text(path=None):
    with open(path or GOLDEN_PATH, encoding='utf-8') as fh:
        return fh.read()


def write_dump(path, dump):
    """Every recomputed row, one JSON line each, sorted; two dumps `diff` to exactly the findings that moved."""
    with open(path, 'w', encoding='utf-8') as fh:
        for name in sorted(dump):
            for line in dump[name]:
                fh.write(canonical_json({'fixture': name, 'row': json.loads(line)}) + '\n')


# ---------------------------------------------------------------------------
# Comparing
# ---------------------------------------------------------------------------

Problem = namedtuple('Problem', 'kind name detail')

#: Kinds that mean a parser now says something else about a fixture that did not change (or the machinery that
#: hashes did): an identity change.
MOVED = ('algorithm', 'parser', 'moved')
#: Kinds that are bookkeeping: a fixture added, removed or edited, a parser key added or removed, the lock's own layout.
BOOKKEEPING = ('new', 'gone', 'edited', 'parser_added', 'parser_removed', 'no_fixture', 'format')


def _show(value):
    text = repr(value)
    return text if len(text) <= _SHOW else text[:_SHOW - 1] + '…'


def _short(code):
    return f'{code[:12]}…' if isinstance(code, str) and len(code) > 13 else code


def _row_changes(golden_rows, actual_rows):
    """Readable lines for the listed rows that differ; a row is named by its uid."""
    have, now = Counter(), Counter()
    for r in golden_rows:
        have[(r['uid'], r['hash_code'], r['row'])] += 1
    for r in actual_rows:
        now[(r['uid'], r['hash_code'], r['row'])] += 1
    gone = sorted((have - now).elements())
    came = sorted((now - have).elements())
    by_uid = {}
    for r in golden_rows:
        by_uid.setdefault(r['uid'], r)
    by_uid_now = {}
    for r in actual_rows:
        by_uid_now.setdefault(r['uid'], r)
    lines = []
    paired = {uid for uid, _h, _r in gone} & {uid for uid, _h, _r in came}
    for uid in sorted(paired):
        old, new = by_uid[uid], by_uid_now[uid]
        parts = []
        if old['hash_code'] != new['hash_code']:
            parts.append(f'hash_code {_short(old["hash_code"])} -> {_short(new["hash_code"])}')
        for field in sorted(set(old.get('hash_inputs', {})) | set(new.get('hash_inputs', {}))):
            before, after = old.get('hash_inputs', {}).get(field), new.get('hash_inputs', {}).get(field)
            if before != after:
                parts.append(f'hash input {field}: {_show(before)} -> {_show(after)}')
        if not parts:
            parts.append('hash_code and its inputs are the same, but another locked field moved '
                         f'(row {old["row"]} -> {new["row"]}); dump both commits to see which')
        lines.append(f'uid {_show(uid)}: ' + '; '.join(parts))
    for uid, _h, _r in gone:
        if uid not in paired:
            lines.append(f'uid {_show(uid)}: no longer produced (among the listed rows)')
    for uid, _h, _r in came:
        if uid not in paired:
            lines.append(f'uid {_show(uid)}: now produced (among the listed rows)')
    return lines


def compare_entry(name, golden, actual):
    """[Problem] for one fixture's lock entry against what the parser gives now."""
    if 'error' in actual:
        return [Problem('moved', name, f'the parser now fails on it: {actual["error"]}')]
    if golden.get('input_sha256') != actual['input_sha256']:
        return [Problem('edited', name, 'the fixture file itself changed (input_sha256)')]
    same = all(golden.get(k) == actual.get(k) for k in ('findings', 'rows_sha256', 'sampled', 'rows',
                                                        'format_valid', 'scan_complete'))
    if same:
        return []
    detail = []
    for signal in ('format_valid', 'scan_complete'):
        if golden.get(signal) != actual.get(signal):
            detail.append(f'{signal} {golden.get(signal)!r} -> {actual.get(signal)!r}')
    if golden.get('findings') != actual['findings']:
        detail.append(f'findings {golden.get("findings")} -> {actual["findings"]}')
    if golden.get('rows_sha256') != actual['rows_sha256']:
        detail.append('rows_sha256 changed: some locked field of some finding moved')
    changes = _row_changes(golden.get('rows', []), actual['rows'])
    if not changes and golden.get('rows_sha256') != actual['rows_sha256']:
        detail.append('none of the listed rows shows it (the fixture has more findings than are listed)')
    if not detail:
        detail.append('the listed rows differ though every finding is the same: the lock itself changed')
    text = '; '.join(detail)
    return [Problem('moved', name, text + ''.join('\n        ' + line for line in changes))]


def _parser_problems(golden, actual):
    problems = []
    for key in sorted(set(golden) | set(actual)):
        if key not in golden:
            problems.append(Problem('parser_added', key, 'a parser key that is not in the lock yet'))
        elif key not in actual:
            problems.append(Problem('parser_removed', key, 'a parser key the lock has, that is no longer registered'))
        elif golden[key] != actual[key]:
            what = [f'{field}: {_show(golden[key].get(field))} -> {_show(actual[key].get(field))}'
                    for field in sorted(set(golden[key]) | set(actual[key]))
                    if golden[key].get(field) != actual[key].get(field)]
            problems.append(Problem('parser', key, '; '.join(what)))
    return problems


def compare(golden, actual):
    """Every way `actual` (what the parsers give now) differs from `golden` (the lock), as [Problem]."""
    problems = []
    for field in ('format', 'hash_algorithm_version', 'sample_limit'):
        if golden.get(field) != actual.get(field):
            kind = 'algorithm' if field == 'hash_algorithm_version' else 'format'
            problems.append(Problem(kind, field, f'{_show(golden.get(field))} -> {_show(actual.get(field))}'))
    if golden.get('no_fixture') != actual.get('no_fixture'):
        problems.append(Problem('no_fixture', 'no_fixture', f'{_show(golden.get("no_fixture"))} -> '
                                                            f'{_show(actual.get("no_fixture"))}'))
    problems += _parser_problems(golden.get('parsers', {}), actual.get('parsers', {}))
    have, now = golden.get('fixtures', {}), actual.get('fixtures', {})
    for name in sorted(set(have) | set(now)):
        if name not in have:
            problems.append(Problem('new', name, 'a fixture that is not in the lock yet'))
        elif name not in now:
            problems.append(Problem('gone', name, 'a fixture the lock has, that is no longer on disk'))
        else:
            problems += compare_entry(name, have[name], now[name])
    return problems


def moved(problems):
    return [p for p in problems if p.kind in MOVED]


def describe(problems, limit=14):
    """The problems as text, identity moves first; long lists are cut after `limit` entries."""
    lines = []
    ordered = sorted(problems, key=lambda p: (0 if p.kind in MOVED else 1, p.kind, p.name))
    for problem in ordered[:limit]:
        lines.append(f'  [{problem.kind}] {problem.name}: {problem.detail}')
    if len(ordered) > limit:
        lines.append(f'  ... and {len(ordered) - limit} more (run `python -m tests.parser_identity_lock` for all)')
    return '\n'.join(lines)


_PRODUCTION_EVENT = """\
An identity change is a PRODUCTION DATA EVENT, not a test update.
`unique_id_from_tool` and `hash_code` are how a reimport recognises a finding it already holds. When a parser gives
the same finding another identity, the next reimport stores it as a NEW finding (a duplicate of the open one) and
closes the old row as "not seen any more" (close_old_findings), in every stream of that scanner in production.

It needs the ORGANIZER'S APPROVAL (dd-dashboard-b3) before the lock is regenerated, and the plan that delivers it
has to say "identity changes" and carry a production check of how many rows move (PARSE-05 and PARSE-07 did).
Do not regenerate the lock to make this test pass."""

_HOW_TO_REGENERATE = """\
If the change is approved and deliberate, regenerate the lock and read the diff:
    python -m tests.parser_identity_lock --write
    git diff tests/fixtures/parser_identity_lock.json      # exactly the fixtures named above should move
To see which finding moved when the list above cannot say (a fixture with more findings than the lock lists), dump
the full rows at the base commit and at yours and `diff` the two files:
    python -m tests.parser_identity_lock --dump /tmp/identity-<commit>.jsonl"""


def failure_message(problems, dump_path=None):
    """What a failing lock test says: what moved, why it matters, who approves it, how to regenerate."""
    parts = [f'The parsers no longer give the identities locked in tests/fixtures/parser_identity_lock.json '
             f'({len(problems)} difference(s)):', describe(problems)]
    if moved(problems):
        parts += ['', _PRODUCTION_EVENT]
    if any(p.kind in BOOKKEEPING for p in problems):
        parts += ['', 'A fixture or parser key added, removed or edited, or a change to the lock\'s own layout, is not '
                      'an identity change by itself, but the lock has to follow it. If you also changed a parser, '
                      'split the two: regenerate with only the fixture edit first, so the parser\'s effect stays '
                      'visible in its own diff.']
    parts += ['', _HOW_TO_REGENERATE]
    if dump_path:
        parts += ['', f'The rows this run computed are in {dump_path} (one JSON line per finding; `diff` it against '
                      f'a dump made at the base commit).']
    return '\n'.join(parts)


# ---------------------------------------------------------------------------
# Coverage: every parser is in the lock, or says why not
# ---------------------------------------------------------------------------

def coverage_problems(golden, parsers=None, no_fixture=None):
    """[str]: every parser key, custom-parser format and SARIF driver registration the lock does not cover.

    `parsers` is the registry (a dict keyed by parser key) and `no_fixture` the excused keys (key -> reason); the
    tests pass a doctored registry to show that a parser added without a fixture fails here.
    """
    parsers = registry() if parsers is None else parsers
    excused = NO_FIXTURE if no_fixture is None else no_fixture
    fixtures = golden.get('fixtures', {})
    locked = Counter()
    for name, entry in fixtures.items():
        locked[name.split('/', 1)[0]] += entry.get('findings', 0)
    problems = []
    for key in sorted(parsers):
        folder = folder_of(key)
        if key in excused:
            if not str(excused[key]).strip():
                problems.append(f'{key!r} is listed in NO_FIXTURE without a reason')
            if locked[folder]:
                problems.append(f'{key!r} is listed in NO_FIXTURE but {folder!r} has fixtures in the lock: '
                                f'remove it from NO_FIXTURE')
        elif not locked[folder]:
            problems.append(
                f'{key!r} has no fixture with findings in the lock: add a report under '
                f'tests/fixtures/parsers/{folder}/ (layout and naming: tests/parser_fixtures.py) and run '
                f'`python -m tests.parser_identity_lock --write`; if it truly cannot have one, list the key in '
                f'NO_FIXTURE with the reason')
    for key in sorted(set(excused) - set(parsers)):
        problems.append(f'NO_FIXTURE names {key!r}, which is not a registered parser key')
    # Fixture folders that no parser key reads would never be locked under any key.
    known_folders = {folder_of(key) for key in parsers}
    for folder in fixture_folders():
        if folder not in known_folders:
            problems.append(f'tests/fixtures/parsers/{folder}/ is read by no parser key')
        elif folder_of(folder) != folder:
            problems.append(f'tests/fixtures/parsers/{folder}/ is an alias; its fixtures belong in '
                            f'tests/fixtures/parsers/{folder_of(folder)}/')
    # The custom ("universal") parser: a case per report format.
    formats = set()
    for case, directory, reports in universal_cases():
        if not reports:
            problems.append(f'custom-parser case {case!r} has no report file')
        try:
            with open(os.path.join(directory, DEFINITION_FILE), encoding='utf-8') as fh:
                formats.add(str(json.load(fh).get('file_format', '')).lower())
        except (OSError, ValueError):
            problems.append(f'custom-parser case {case!r} has no readable {DEFINITION_FILE}')
    for wanted in UNIVERSAL_FORMATS:
        if wanted not in formats:
            problems.append(f'no custom-parser (universal) case reads a {wanted} report: add '
                            f'tests/fixtures/parsers-universal/<case>/ with a {DEFINITION_FILE} and a report')
    if formats and not any(name.startswith(f'{UNIVERSAL_PREFIX}/') for name in fixtures):
        problems.append('the custom-parser (universal) cases are not in the lock yet')
    # SARIF driver registrations produce identities through the SARIF parser keys.
    from services import scanner_catalog_service as catalog
    for key in sorted(catalog.SARIF_PARSER_KEYS):
        if key not in parsers:
            problems.append(f'SARIF parser key {key!r} (scanner_catalog_service.SARIF_PARSER_KEYS) is not registered')
    for name, parser_key, _category, _aliases, drivers in catalog.DEFAULT_SCANNERS:
        if drivers and parser_key not in catalog.SARIF_PARSER_KEYS:
            problems.append(f'{name!r} registers SARIF drivers {list(drivers)} but its parser {parser_key!r} is not '
                            f'a SARIF parser key')
    return problems


def alias_problems(golden):
    """[str]: an alias key that hashes a fixture differently from the parser key it is an alias of.

    Every key reads its catalog name's fixtures. The lock holds them under that name; this parses them again under
    each alias (`Semgrep Scan`, `Fortify (FPR)`, `OpenVAS Parser v2`, ...) and compares the full rows, so "an
    alias never changes a finding's identity" is a fact about the rows, not only about the field lists.
    """
    problems = []
    for folder, keys in sorted(keys_by_folder().items()):
        for key in keys:
            if key == folder:
                continue
            for filename in fx.fixture_files(folder):
                name = fixture_name(folder, filename)
                have = golden.get('fixtures', {}).get(name)
                entry, _lines = _fixture_entry(folder, filename, key=key)
                if have is None:
                    continue    # not locked yet: the main comparison says so
                if 'error' in entry or any(entry.get(k) != have.get(k) for k in ('findings', 'rows_sha256')):
                    problems.append(f'{key!r} gives other identities than {folder!r} for {filename}: '
                                    f'{entry.get("error") or "rows differ"}')
    return problems


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def errors_in(golden):
    return {name: entry['error'] for name, entry in golden['fixtures'].items() if 'error' in entry}


def _main_check(args):
    golden_now, _dump = collect()
    try:
        locked = load_golden()
    except FileNotFoundError:
        print(f'No lock file at {GOLDEN_PATH}; run with --write once it is approved.')
        return 1
    problems = compare(locked, golden_now)
    if not problems:
        count = sum(e['findings'] for e in golden_now['fixtures'].values())
        print(f'The lock holds: {len(golden_now["fixtures"])} fixtures, {len(golden_now["parsers"])} parsers, '
              f'{count} findings.')
        return 0
    print(failure_message(problems))
    return 1


def _main_write(args):
    golden_now, _dump = collect()
    broken = errors_in(golden_now)
    if broken:
        print('Refusing to lock a fixture the parser fails on; fix the parser first:')
        for name, error in sorted(broken.items()):
            print(f'  {name}: {error}')
        return 2
    try:
        previous = load_golden()
    except FileNotFoundError:
        previous = None
    if previous is not None:
        problems = compare(previous, golden_now)
        print(f'This regeneration changes {len(problems)} thing(s) in the lock:' if problems
              else 'Nothing changes: the lock already matches.')
        if problems:
            print(describe(problems, limit=40))
            if moved(problems):
                print('\n' + _PRODUCTION_EVENT)
    gaps = coverage_problems(golden_now)
    if gaps:
        print('\nWarning, the lock does not cover everything:')
        for gap in gaps:
            print(f'  {gap}')
    with open(GOLDEN_PATH, 'w', encoding='utf-8') as fh:
        fh.write(render(golden_now))
    count = sum(e['findings'] for e in golden_now['fixtures'].values())
    print(f'\nWrote {GOLDEN_PATH}: {len(golden_now["fixtures"])} fixtures, {len(golden_now["parsers"])} parsers, '
          f'{count} findings.')
    return 0


def _main_dump(args):
    _golden, dump = collect()
    skipped = []
    if args.examples:
        extra, skipped = collect_examples(args.examples)
        dump.update(extra)
    write_dump(args.dump, dump)
    with open(args.dump, 'rb') as fh:
        digest = _sha256(fh.read())
    print(f'Wrote {sum(len(lines) for lines in dump.values())} rows of {len(dump)} fixtures to {args.dump}')
    print(f'sha256 {digest}')
    if skipped:
        print(f'Not read, no known parser for: {", ".join(skipped)}')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='python -m tests.parser_identity_lock',
        description="The parsers' identity lock (PARSE-10). Without an option it compares the fixtures with the "
                    "lock and exits 1 when an identity moved.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='compare with the lock (the default)')
    mode.add_argument('--write', action='store_true',
                      help='regenerate the lock. An identity change is a production data event and needs the '
                           "organizer's approval first")
    mode.add_argument('--dump', metavar='FILE', help='write every recomputed row as a JSON line, to diff two commits')
    parser.add_argument('--examples', metavar='DIR',
                        help='with --dump: also the real reports in DIR (.examples/), for a before-and-after check')
    args = parser.parse_args(argv)
    if args.examples and not args.dump:
        parser.error('--examples goes with --dump')
    if args.write:
        return _main_write(args)
    if args.dump:
        return _main_dump(args)
    return _main_check(args)


def write_failure_dump(dump):
    """A temporary file with the rows this run computed, for `diff` against a dump from the base commit."""
    handle, path = tempfile.mkstemp(prefix='parser-identity-lock-', suffix='.jsonl')
    os.close(handle)
    write_dump(path, dump)
    return path


if __name__ == '__main__':
    sys.exit(main())
