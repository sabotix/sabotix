"""PARSE-10 part 1b: what each parser's own copy of a duplicated helper does today, on the same odd inputs.

The identity lock only sees what the fixtures feed the parsers. It does not see `None`, `0`, a padded string or a
lower-case `cve-`, so a "harmless" clean-up while moving a helper (a dropped `strip`, `None` read as 'None', a
case-insensitive regex, last-wins instead of first-wins) passed it (see the plan's Ilerleme, "Kilit neyi görmez").
This grid pins the output of EVERY copy, one by one. Where copies disagree today, each one's own behaviour is pinned
and the disagreement is listed in `DISAGREEMENTS` below; nothing here says a copy is right.

Outputs are compared as `repr()`, so `0` and `False`, `''` and `None`, `'79'` and `79` stay different.

Moving a helper to `fields.py` / `identity.py` must leave this file green. If a copy has to change, that is a
behaviour change: a task of its own, with the production check, not part of a move.

Parts 2 and 3 moved the verbatim copies into `services/parsers/fields.py` and the same-identity functions into
`identity.py`. Where a helper has one copy, the grid pins that one (its outputs are the ones every former copy had);
`FIELD_USERS` and `MERGE_USERS` pin that each module that used a copy now holds the shared object, under the name its
call sites use, and `FORMER_COPIES` that the modules they left hold none. A copy that reads differently stays in its
module and in the grid.

To regenerate `EXPECTED` after a decided behaviour change: `poetry run python -m tests.test_parse_10_helper_grid --write`.
"""
import importlib
import io
import re
import sys
import unittest
import xml.etree.ElementTree as ET

from services.parsers.base import ParsedFinding

_P = 'services.parsers.'


def mod(name):
    return importlib.import_module(_P + name)


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

#: Scalar inputs for the text / list helpers. Labels are the keys of EXPECTED.
VALUES = [
    ('None', None), ("''", ''), ("' x '", ' x '), ('0', 0), ('False', False), ('[]', []), ('{}', {}),
    ("['a']", ['a']), ("' '", ' '), ("'x'", 'x'), ('1.5', 1.5), ('(1,)', (1,)),
    ("'cve-2024-1234'", 'cve-2024-1234'), ("'CVE-2024-1234'", 'CVE-2024-1234'), ("' Cve-2024-1234 '", ' Cve-2024-1234 '),
]

#: Strings for the CVE regexes and prefix checks.
CVE_STRINGS = [
    ('None', None), ("''", ''), ("'CVE-2024-1234'", 'CVE-2024-1234'), ("'cve-2024-1234'", 'cve-2024-1234'),
    ("'Cve-2024-1234'", 'Cve-2024-1234'), ("' CVE-2024-1234'", ' CVE-2024-1234'), ("'CVE-2024-1234 '", 'CVE-2024-1234 '),
    ("'CVE-2024-1234\\n'", 'CVE-2024-1234\n'), ("'CVE-2024-123'", 'CVE-2024-123'), ("'CVE-24-1234'", 'CVE-24-1234'),
    ("'CVE-2024-1234567'", 'CVE-2024-1234567'), ("'CVE-2024-1234 CVE-2024-9999'", 'CVE-2024-1234 CVE-2024-9999'),
    ("'GHSA-abcd-efgh-ijkl'", 'GHSA-abcd-efgh-ijkl'), ("'CVE-'", 'CVE-'), ("'CVE-2024-1234x'", 'CVE-2024-1234x'),
]

#: CWE strings and numbers, with and without leading zeros.
CWE_VALUES = [
    ('None', None), ("''", ''), ('0', 0), ('79', 79), ('-1', -1), ('True', True), ("'79'", '79'), ("'079'", '079'),
    ("'0079'", '0079'), ("'000'", '000'), ("'0'", '0'), ("' 79 '", ' 79 '), ("'CWE-79'", 'CWE-79'),
    ("'cwe-79'", 'cwe-79'), ("'CWE-079'", 'CWE-079'), ("'CWE_79'", 'CWE_79'), ("'CWE 79'", 'CWE 79'),
    ("'CWE-79: XSS'", 'CWE-79: XSS'), ("'79abc'", '79abc'), ("'abc'", 'abc'), ("'CWE-'", 'CWE-'),
    ("'CWE ID 079'", 'CWE ID 079'), ("'[2] CWE ID 089, CWE ID 0022'", '[2] CWE ID 089, CWE ID 0022'),
    ("'CWE:079'", 'CWE:079'), ("'xCWE-79'", 'xCWE-79'), ("['CWE-79']", ['CWE-79']),
]


def xml_case(label, body):
    return label, ET.fromstring(f'<root>{body}</root>')


#: (label, element) for the XML child-text helpers; the child is always `<c>` (and `a/b` for a path).
XML_CASES = [
    xml_case('no child', ''),
    xml_case('empty child', '<c/>'),
    xml_case('empty pair', '<c></c>'),
    xml_case('blank child', '<c>   </c>'),
    xml_case('padded child', '<c>  x  </c>'),
    xml_case('zero child', '<c>0</c>'),
    xml_case('newlines', '<c>\n  x\n  y\n</c>'),
    xml_case('nested element only', '<c><i>inner</i></c>'),
    xml_case('text then element', '<c>lead<i>inner</i>tail</c>'),
    xml_case('two children', '<c>first</c><c>second</c>'),
    xml_case('deeper path', '<a><b>deep</b></a>'),
    xml_case('cdata-like', '<c>&lt;b&gt; x</c>'),
]

#: (label, (ecosystem, namespace)) for the package tags.
PACKAGE_TAG_INPUTS = [
    ('None, None', (None, None)), ("'', ''", ('', '')), ("'npm', ''", ('npm', '')), ("'npm', None", ('npm', None)),
    ("'', '@scope'", ('', '@scope')), ("'maven', 'org.x'", ('maven', 'org.x')),
    ("' pypi ', ' ns '", (' pypi ', ' ns ')), ('0, 0', (0, 0)), ("'PyPI', 'A/B'", ('PyPI', 'A/B')),
]

#: (label, report) for the lenient JSON read of the legacy parsers; bytes are read through BytesIO, text through StringIO.
JSON_REPORTS = [
    ('object', b'{"a": 1}'), ('array', b'[1, "x"]'), ('null', b'null'), ('empty', b''), ('blank', b'  \n'),
    ('byte order mark', b'\xef\xbb\xbf{"a": 1}'), ('two byte order marks', b'\xef\xbb\xbf\xef\xbb\xbf{"a": 1}'),
    ('byte that is not UTF-8', b'{"a": "x\xffy"}'), ('latin-1 text', b'{"a": "caf\xe9"}'),
    ('UTF-16 with its mark', '{"a": 1}'.encode('utf-16')), ('not JSON', b'not json'), ('cut', b'{"a": '),
    ('text stream', '{"a": 1}'), ('text stream, not JSON', 'not json'),
]


def _row(uid, severity, title='t', description='', version='', file_path='', line=None, **rest):
    return ParsedFinding(title=title, severity=severity, description=description, unique_id_from_tool=uid,
                         component_version=version, file_path=file_path, line=line, **rest)


def _tag(f):
    return f'{f.unique_id_from_tool}:{f.severity}:{f.title}:{f.component_version}:{f.line}'


#: (label, builder) for the "same identity" functions. Builders make fresh rows on each call: the helpers mutate.
def _rows_cases():
    return [
        ('empty', lambda: []),
        ('one', lambda: [_row('a', 'High')]),
        ('low then high', lambda: [_row('a', 'Low', 'first'), _row('a', 'High', 'second')]),
        ('high then low', lambda: [_row('a', 'High', 'first'), _row('a', 'Low', 'second')]),
        ('equal severity', lambda: [_row('a', 'High', 'first'), _row('a', 'High', 'second')]),
        ('equal severity reversed', lambda: [_row('a', 'High', 'second'), _row('a', 'High', 'first')]),
        ('three severities', lambda: [_row('a', 'Medium', 'm'), _row('a', 'Critical', 'c'), _row('a', 'Low', 'l')]),
        ('unknown severity vs Info', lambda: [_row('a', 'Bogus', 'bogus'), _row('a', 'Info', 'info')]),
        ('unknown severity vs Low', lambda: [_row('a', 'Low', 'low'), _row('a', 'Bogus', 'bogus')]),
        ('versions differ', lambda: [_row('a', 'High', 'v', version='1.0'), _row('a', 'High', 'v', version='2.0')]),
        ('same version twice', lambda: [_row('a', 'High', 'v', version='1.0'), _row('a', 'Low', 'v', version='1.0')]),
        ('blank uid twice', lambda: [_row('', 'Low', 'x'), _row('', 'High', 'y')]),
        ('two identities, out of order', lambda: [_row('b', 'Low', 'b1'), _row('a', 'High', 'a1'),
                                                   _row('b', 'High', 'b2')]),
        ('line tie-break', lambda: [_row('a', 'High', 't', line=None), _row('a', 'High', 't', line=0),
                                    _row('a', 'High', 't', line=7)]),
        ('description tie-break', lambda: [_row('a', 'High', 't', description='z'),
                                           _row('a', 'High', 't', description='a')]),
        ('evidence tie-break', lambda: [_row('a', 'High', 't', dast_evidence={'evidence': 'b'}),
                                        _row('a', 'High', 't', dast_evidence={'evidence': 'a'}),
                                        _row('a', 'High', 't', dast_evidence=None)]),
        ('many evidence values', lambda: [_row('a', 'Low', 't', dast_evidence={'evidence': f'e{i}'}) for i in range(7)]),
        ('none uid', lambda: [_row(None, 'Low', 'x'), _row(None, 'High', 'y')]),
    ]


def _show_rows(rows):
    return [(_tag(f), f.description, f.dast_evidence) if f.description or f.dast_evidence else _tag(f) for f in rows]


# ---------------------------------------------------------------------------
# The copies: (helper, copy label) -> callable(input) -> anything
# ---------------------------------------------------------------------------

def _safe(fn, value):
    try:
        return repr(fn(value))
    except Exception as exc:  # noqa: BLE001 - a copy that raises is behaviour worth pinning
        return f'raises {type(exc).__name__}'


def _regex_hit(pattern, how='match', group=None):
    def run(value):
        found = getattr(pattern, how)(value)
        if found is None:
            return None
        return found.group(group) if group is not None else True
    return run


def _json_lenient(report):
    """`fields.load_json_lenient` on one report; a refusal is pinned with its message, which names the file."""
    from services.parsers import ParseError
    stream = io.StringIO(report) if isinstance(report, str) else io.BytesIO(report)
    try:
        return mod('fields').load_json_lenient(stream, 'r.json')
    except ParseError as exc:
        return f'ParseError: {exc}'


def _findall(pattern):
    return lambda value: pattern.findall(value)


def _gitlab_cwe(value):
    return mod('gitlab').GitLabSecurityReportParser._cwe([{'type': 'cwe', 'value': value}])


def _fortify_cwe(value):
    """Fortify's own extraction (`fortify.py` around :332): first `CWE ID n`, zeros stripped by hand."""
    matches = mod('fortify')._CWE_RE.findall(value)
    return (matches[0].lstrip('0') or matches[0]) if matches else ''


def _sarif_relationship(value):
    return mod('sarif')._cwe_from_relationships(
        [{'target': {'id': value, 'toolComponent': {'name': 'CWE'}}}])


def _sarif_inline(value):
    """`sarif.py`'s inline `re.search(r"CWE-(\\d+)", str(x), re.IGNORECASE)`, on a property string."""
    found = re.search(r'CWE-(\d+)', str(value), re.IGNORECASE)
    return found.group(1) if found else ''


def _pip_audit_cve(value):
    finding = mod('pip_audit').PipAuditParser()._finding(
        {'name': 'p', 'version': '1'}, {'id': value, 'aliases': [], 'fix_versions': []})
    return finding.cve


def _pip_audit_cve_alias(value):
    finding = mod('pip_audit').PipAuditParser()._finding(
        {'name': 'p', 'version': '1'}, {'id': 'PYSEC-1', 'aliases': [value], 'fix_versions': []})
    return finding.cve


def _grype_cve(value):
    return mod('grype')._cve_of(mod('grype')._text(value), [])


def _grype_cve_related(value):
    return mod('grype')._cve_of('GHSA-x', [{'id': value}])


def _cyclonedx_cve(value):
    return mod('cyclonedx')._cve_of(value if value is not None else '', [])


def _cyclonedx_cve_reference(value):
    return mod('cyclonedx')._cve_of('GHSA-x', [{'id': value}])


def _snyk_cve(value):
    """`snyk.py` takes the first listed CVE as it is: no check at all."""
    parser = mod('snyk').SnykParser()
    import json
    report = {'vulnerabilities': [{'packageName': 'p', 'title': 't', 'severity': 'high', 'version': '1',
                                   'identifiers': {'CVE': [value] if value is not None else []}}]}
    return parser.parse(io.BytesIO(json.dumps(report).encode()), 'r.json')[0].cve


def _osv_cve(value):
    import json
    report = {'results': [{'source': {'path': 'x'}, 'packages': [{'package': {'name': 'p', 'version': '1',
              'ecosystem': 'PyPI'}, 'vulnerabilities': [{'id': value or 'X-1', 'aliases': [], 'summary': 's'}]}]}]}
    found = mod('osv').OSVParser().parse(io.BytesIO(json.dumps(report).encode()), 'r.json')
    return found[0].cve


def _osv_cve_alias(value):
    import json
    report = {'results': [{'source': {'path': 'x'}, 'packages': [{'package': {'name': 'p', 'version': '1',
              'ecosystem': 'PyPI'}, 'vulnerabilities': [{'id': 'GHSA-x', 'aliases': [value], 'summary': 's'}]}]}]}
    found = mod('osv').OSVParser().parse(io.BytesIO(json.dumps(report).encode()), 'r.json')
    return found[0].cve


def _sev_lookup(module):
    def run(word):
        table = [v for v in vars(module).values() if hasattr(v, 'lookup') and hasattr(v, 'tally')]
        return [v.lookup(word) for v in table]
    return run


#: PARSE-10 part 2: for each shared reader in `fields.py`, the modules that use it and the name each one calls it by.
#: Their own copies were removed; `HelperGridTest` checks that each of these names is the shared object.
FIELD_USERS = {
    'text': {'gitlab': '_text', 'grype': '_text', 'npm_audit': '_text', 'pip_audit': '_text'},
    'as_array': {'gitlab': '_list', 'grype': '_list', 'npm_audit': '_list', 'pip_audit': '_list', 'snyk_code': '_list'},
    'xml_child_text': {'burp': '_text', 'nessus': '_text', 'openvas': '_text'},
    'CVE_ID': {'cyclonedx': 'CVE_ID', 'nessus': 'CVE_ID', 'nuclei': 'CVE_ID', 'openvas': 'CVE_ID'},
    'package_tags': {'gitlab': 'package_tags', 'grype': 'package_tags', 'npm_audit': 'package_tags',
                     'owasp_dep_check': 'package_tags', 'pip_audit': 'package_tags', 'trivy': 'package_tags'},
    'load_json_lenient': {'sarif': 'load_json_lenient', 'snyk': 'load_json_lenient', 'trivy': 'load_json_lenient'},
}


def text_copies():
    """The shared text reader (gitlab, grype, npm_audit and pip_audit had one copy each) and the one that differs."""
    return {'fields.text': mod('fields').text, 'snyk_code._text': mod('snyk_code')._text}


def list_copies():
    copies = {'fields.as_array': mod('fields').as_array}
    copies['sast_common.as_list'] = mod('sast_common').as_list
    copies['nuclei._as_list'] = mod('nuclei')._as_list
    return copies


def cve_regex_copies():
    return {'fields.CVE_ID': _regex_hit(mod('fields').CVE_ID)}


def cve_prefix_copies():
    """Behaviour of the CVE prefix / resolution variants, through the function that holds each one."""
    return {
        'grype._cve_of(id)': _grype_cve,
        'grype._cve_of(related)': _grype_cve_related,
        'pip_audit._finding(id)': _pip_audit_cve,
        'pip_audit._finding(alias)': _pip_audit_cve_alias,
        'cyclonedx._cve_of(id)': _cyclonedx_cve,
        'cyclonedx._cve_of(reference)': _cyclonedx_cve_reference,
        'snyk.parse(first CVE identifier)': _snyk_cve,
        'osv.parse(id)': _osv_cve,
        'osv.parse(alias)': _osv_cve_alias,
    }


def cwe_copies():
    return {
        'sast_common.cwe_number': mod('sast_common').cwe_number,
        'kics._cwe': mod('kics')._cwe,
        'gitlab._cwe': _gitlab_cwe,
        'osv._CWE_RE.search': _regex_hit(mod('osv')._CWE_RE, 'search', 1),
        'burp._CWE.search': _regex_hit(mod('burp')._CWE, 'search', 1),
        'nessus._CWE_XREF.match': _regex_hit(mod('nessus')._CWE_XREF, 'match', 1),
        'fortify._CWE_RE (first, zeros stripped)': _fortify_cwe,
        'sarif._cwe_from_relationships': _sarif_relationship,
        'sarif inline CWE-(\\d+)': _sarif_inline,
    }


def xml_text_copies():
    return {'fields.xml_child_text': mod('fields').xml_child_text}


SEVERITY_WORDS = [('None', None), ("''", ''), ("' '", ' '), ('0', 0), ("'critical'", 'critical'),
                  ("'CRITICAL'", 'CRITICAL'), ("' High '", ' High '), ("'Medium'", 'Medium'), ("'moderate'", 'moderate'),
                  ("'low'", 'low'), ("'info'", 'info'), ("'informational'", 'informational'), ("'none'", 'none'),
                  ("'unknown'", 'unknown'), ("'negligible'", 'negligible'), ("'warning'", 'warning'),
                  ("'error'", 'error'), ("'note'", 'note'), ("'trace'", 'trace'), ("'false positive'", 'false positive'),
                  ('3', 3), ("'4.5'", '4.5')]

SEVERITY_MODULES = ['bandit', 'burp', 'checkov', 'cyclonedx', 'gitlab', 'gosec', 'grype', 'kics', 'nessus',
                    'npm_audit', 'nuclei', 'openvas', 'osv', 'owasp_dep_check', 'sarif', 'semgrep_json', 'snyk',
                    'sonarqube', 'trivy', 'zap']


def severity_word_tables():
    """{module.NAME: SeverityWords}, every table a parser module states (the tables PARSE-05 collected)."""
    tables = {}
    for name in SEVERITY_MODULES:
        for attr, value in sorted(vars(mod(name)).items()):
            if hasattr(value, 'lookup') and hasattr(value, 'tally') and not isinstance(value, type):
                tables[f'{name}.{attr}'] = value
    return tables


def merge_copies():
    identity = mod('identity')
    return {
        'identity.merge_same_identity': lambda rows: identity.merge_same_identity(rows, 'scanner', 'f.json'),
        'identity.one_per_identity': identity.one_per_identity,
        'identity.collapse_same_identity': identity.collapse_same_identity,
        'zap.collapse_same_identity': mod('zap').collapse_same_identity,
    }


#: Which modules use which shared function (by name). A module that defines its own copy is in `merge_copies`.
#: PARSE-10 part 3 moved `one_per_identity` (from `base`, which `sast_common` passed on) and `collapse_same_identity`
#: (from `report_reading`, which still ends `disambiguate` with it) into `identity.py`.
MERGE_USERS = {
    'identity.merge_same_identity': ('gitlab', 'grype', 'npm_audit', 'pip_audit'),
    'identity.one_per_identity': ('bandit', 'sonarqube', 'snyk', 'sarif'),
    # PARSE-08 part 2: the parsers that also emit the results their tool suppressed. It reduces the unsuppressed rows
    # with identity.one_per_identity itself (pinned above), so their identities are the ones that helper gives.
    'identity.one_per_identity_keeping_suppressed': ('gosec', 'semgrep_json'),
    'identity.collapse_same_identity': ('burp', 'nuclei', 'checkov', 'snyk_code', 'report_reading'),
}

MERGE_FUNCTION_NAMES = {
    'identity.merge_same_identity': 'merge_same_identity',
    'identity.one_per_identity': 'one_per_identity',
    'identity.one_per_identity_keeping_suppressed': 'one_per_identity_keeping_suppressed',
    'identity.collapse_same_identity': 'collapse_same_identity',
}

#: Names that held a copy (or passed one on) before PARSE-10 parts 2 and 3 and are gone now. A module that has one
#: again holds a second copy the grid does not see; the names a module still calls a shared object by are checked
#: by `FIELD_USERS` and `MERGE_USERS` instead.
FORMER_COPIES = {
    'base': ('one_per_identity', 'one_per_identity_keeping_suppressed'),
    'sast_common': ('one_per_identity', 'one_per_identity_keeping_suppressed'),
    'cyclonedx': ('_CVE_RE',), 'nessus': ('_CVE',), 'nuclei': ('_CVE',), 'openvas': ('_CVE',),
}


def compute():
    """The whole grid: {(helper, copy): {input label: repr of the output}}."""
    grid = {}

    def fill(helper, copies, inputs, call=lambda fn, value: fn(value)):
        for copy, fn in copies.items():
            grid[(helper, copy)] = {label: _safe(lambda v, fn=fn: call(fn, v), value) for label, value in inputs}

    fill('text', text_copies(), VALUES)
    fill('list', list_copies(), VALUES)
    fill('xml child text', xml_text_copies(), XML_CASES,
         call=lambda fn, elem: fn(elem, 'a/b' if elem.find('a/b') is not None else 'c'))
    fill('cve full match', cve_regex_copies(), CVE_STRINGS)
    fill('cve prefix', cve_prefix_copies(), CVE_STRINGS)
    fill('cwe', cwe_copies(), CWE_VALUES)
    fill('package tags', {'fields.package_tags': mod('fields').package_tags}, PACKAGE_TAG_INPUTS,
         call=lambda fn, pair: fn(*pair))
    fill('json read', {'fields.load_json_lenient': _json_lenient}, JSON_REPORTS)
    for copy, fn in merge_copies().items():
        grid[('same identity', copy)] = {
            label: _safe(lambda build, fn=fn: _show_rows(fn(build())), build) for label, build in _rows_cases()}
    for name, words in severity_word_tables().items():
        grid[('severity words', name)] = {label: _safe(words.lookup, word) for label, word in SEVERITY_WORDS}
        grid[('severity read', name)] = {
            label: _safe(lambda w, words=words: (words.tally().read(w)), word) for label, word in SEVERITY_WORDS}
    return grid


#: Where copies that look alike do NOT behave alike today (from EXPECTED; each copy keeps its own behaviour above).
DISAGREEMENTS = """\
text: one copy since part 2, `fields.text` (gitlab, grype, npm_audit, pip_audit had four identical ones);
      `snyk_code._text` reads only text: 0, False, 1.5, [] and {} read as '' there, as '0', 'False'... through fields.
xml child text: one copy, `fields.xml_child_text` (burp, nessus, openvas had three identical ones).
cve full match: one copy, `fields.CVE_ID` (cyclonedx, nessus, nuclei, openvas); `$` also accepts a trailing newline.
list: `fields.as_array` (gitlab, grype, npm_audit, pip_audit, snyk_code) returns [] for any non-list;
      `sast_common.as_list` also wraps a str; `nuclei._as_list` wraps any scalar except None and ''
      (0, False, {} become [0], [False], [{}]).
package tags, json read: one copy each (`fields.package_tags`, `fields.load_json_lenient`), no other to disagree with.
cve prefix: grype and pip_audit upper-case and accept any 'CVE-' prefix ('cve-2024-1234x' -> 'CVE-2024-1234X'),
      trimming spaces; osv trims but is case-sensitive, does not upper-case; cyclonedx needs the full pattern and does
      not trim; snyk takes the first listed CVE unchecked (even 'GHSA-...' or lower case).
cwe: `sast_common.cwe_number` drops leading zeros and accepts 'CWE_79'/'CWE 79'/'79abc'; kics and gitlab keep the zeros
      and accept only digits after an optional 'CWE-'; gitlab keeps int 0 as '0'; the regex copies (osv, burp, sarif)
      keep the zeros; burp is case-sensitive, osv and sarif are not; burp/osv match anywhere ('xCWE-79'); nessus needs
      'CWE:n'; fortify reads only 'CWE ID n' and strips zeros; None/int raise TypeError in the regex copies.
same identity (three in identity.py since part 3, its docstring says why; zap's own in zap.py): one_per_identity keeps
      the FIRST equal-severity row and keeps blank/None-uid rows; the other three pick by content (last title wins) and
      merge blank uids; only merge_same_identity adds 'Reported at versions'; only zap.collapse_same_identity appends
      '**n instances**' and rewrites the description; merge_same_identity sorts by uid, one_per_identity and
      collapse_same_identity keep report order (zap by first appearance).
severity words: see EXPECTED; every parser has its own table.
"""

EXPECTED = {
    ('cve full match', 'fields.CVE_ID'): {
        'None': 'raises TypeError',
        "''": 'None',
        "'CVE-2024-1234'": 'True',
        "'cve-2024-1234'": 'None',
        "'Cve-2024-1234'": 'None',
        "' CVE-2024-1234'": 'None',
        "'CVE-2024-1234 '": 'None',
        "'CVE-2024-1234\\n'": 'True',
        "'CVE-2024-123'": 'None',
        "'CVE-24-1234'": 'None',
        "'CVE-2024-1234567'": 'True',
        "'CVE-2024-1234 CVE-2024-9999'": 'None',
        "'GHSA-abcd-efgh-ijkl'": 'None',
        "'CVE-'": 'None',
        "'CVE-2024-1234x'": 'None',
    },
    ('cve prefix', 'cyclonedx._cve_of(id)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "''",
        "'Cve-2024-1234'": "''",
        "' CVE-2024-1234'": "''",
        "'CVE-2024-1234 '": "''",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234\\n'",
        "'CVE-2024-123'": "''",
        "'CVE-24-1234'": "''",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "''",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "''",
        "'CVE-2024-1234x'": "''",
    },
    ('cve prefix', 'cyclonedx._cve_of(reference)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "''",
        "'Cve-2024-1234'": "''",
        "' CVE-2024-1234'": "''",
        "'CVE-2024-1234 '": "''",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234\\n'",
        "'CVE-2024-123'": "''",
        "'CVE-24-1234'": "''",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "''",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "''",
        "'CVE-2024-1234x'": "''",
    },
    ('cve prefix', 'grype._cve_of(id)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "'CVE-2024-1234'",
        "'Cve-2024-1234'": "'CVE-2024-1234'",
        "' CVE-2024-1234'": "'CVE-2024-1234'",
        "'CVE-2024-1234 '": "'CVE-2024-1234'",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234'",
        "'CVE-2024-123'": "'CVE-2024-123'",
        "'CVE-24-1234'": "'CVE-24-1234'",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "'CVE-2024-1234 CVE-2024-9999'",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "'CVE-'",
        "'CVE-2024-1234x'": "'CVE-2024-1234X'",
    },
    ('cve prefix', 'grype._cve_of(related)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "'CVE-2024-1234'",
        "'Cve-2024-1234'": "'CVE-2024-1234'",
        "' CVE-2024-1234'": "'CVE-2024-1234'",
        "'CVE-2024-1234 '": "'CVE-2024-1234'",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234'",
        "'CVE-2024-123'": "'CVE-2024-123'",
        "'CVE-24-1234'": "'CVE-24-1234'",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "'CVE-2024-1234 CVE-2024-9999'",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "'CVE-'",
        "'CVE-2024-1234x'": "'CVE-2024-1234X'",
    },
    ('cve prefix', 'osv.parse(alias)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "''",
        "'Cve-2024-1234'": "''",
        "' CVE-2024-1234'": "'CVE-2024-1234'",
        "'CVE-2024-1234 '": "'CVE-2024-1234'",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234'",
        "'CVE-2024-123'": "'CVE-2024-123'",
        "'CVE-24-1234'": "'CVE-24-1234'",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "'CVE-2024-1234 CVE-2024-9999'",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "'CVE-'",
        "'CVE-2024-1234x'": "'CVE-2024-1234x'",
    },
    ('cve prefix', 'osv.parse(id)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "''",
        "'Cve-2024-1234'": "''",
        "' CVE-2024-1234'": "'CVE-2024-1234'",
        "'CVE-2024-1234 '": "'CVE-2024-1234'",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234'",
        "'CVE-2024-123'": "'CVE-2024-123'",
        "'CVE-24-1234'": "'CVE-24-1234'",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "'CVE-2024-1234 CVE-2024-9999'",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "'CVE-'",
        "'CVE-2024-1234x'": "'CVE-2024-1234x'",
    },
    ('cve prefix', 'pip_audit._finding(alias)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "'CVE-2024-1234'",
        "'Cve-2024-1234'": "'CVE-2024-1234'",
        "' CVE-2024-1234'": "'CVE-2024-1234'",
        "'CVE-2024-1234 '": "'CVE-2024-1234'",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234'",
        "'CVE-2024-123'": "'CVE-2024-123'",
        "'CVE-24-1234'": "'CVE-24-1234'",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "'CVE-2024-1234 CVE-2024-9999'",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "'CVE-'",
        "'CVE-2024-1234x'": "'CVE-2024-1234X'",
    },
    ('cve prefix', 'pip_audit._finding(id)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "'CVE-2024-1234'",
        "'Cve-2024-1234'": "'CVE-2024-1234'",
        "' CVE-2024-1234'": "'CVE-2024-1234'",
        "'CVE-2024-1234 '": "'CVE-2024-1234'",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234'",
        "'CVE-2024-123'": "'CVE-2024-123'",
        "'CVE-24-1234'": "'CVE-24-1234'",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "'CVE-2024-1234 CVE-2024-9999'",
        "'GHSA-abcd-efgh-ijkl'": "''",
        "'CVE-'": "'CVE-'",
        "'CVE-2024-1234x'": "'CVE-2024-1234X'",
    },
    ('cve prefix', 'snyk.parse(first CVE identifier)'): {
        'None': "''",
        "''": "''",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "'cve-2024-1234'": "'cve-2024-1234'",
        "'Cve-2024-1234'": "'Cve-2024-1234'",
        "' CVE-2024-1234'": "' CVE-2024-1234'",
        "'CVE-2024-1234 '": "'CVE-2024-1234 '",
        "'CVE-2024-1234\\n'": "'CVE-2024-1234\\n'",
        "'CVE-2024-123'": "'CVE-2024-123'",
        "'CVE-24-1234'": "'CVE-24-1234'",
        "'CVE-2024-1234567'": "'CVE-2024-1234567'",
        "'CVE-2024-1234 CVE-2024-9999'": "'CVE-2024-1234 CVE-2024-9999'",
        "'GHSA-abcd-efgh-ijkl'": "'GHSA-abcd-efgh-ijkl'",
        "'CVE-'": "'CVE-'",
        "'CVE-2024-1234x'": "'CVE-2024-1234x'",
    },
    ('cwe', 'burp._CWE.search'): {
        'None': 'raises TypeError',
        "''": 'None',
        '0': 'raises TypeError',
        '79': 'raises TypeError',
        '-1': 'raises TypeError',
        'True': 'raises TypeError',
        "'79'": 'None',
        "'079'": 'None',
        "'0079'": 'None',
        "'000'": 'None',
        "'0'": 'None',
        "' 79 '": 'None',
        "'CWE-79'": "'79'",
        "'cwe-79'": 'None',
        "'CWE-079'": "'079'",
        "'CWE_79'": 'None',
        "'CWE 79'": 'None',
        "'CWE-79: XSS'": "'79'",
        "'79abc'": 'None',
        "'abc'": 'None',
        "'CWE-'": 'None',
        "'CWE ID 079'": 'None',
        "'[2] CWE ID 089, CWE ID 0022'": 'None',
        "'CWE:079'": 'None',
        "'xCWE-79'": "'79'",
        "['CWE-79']": 'raises TypeError',
    },
    ('cwe', 'fortify._CWE_RE (first, zeros stripped)'): {
        'None': 'raises TypeError',
        "''": "''",
        '0': 'raises TypeError',
        '79': 'raises TypeError',
        '-1': 'raises TypeError',
        'True': 'raises TypeError',
        "'79'": "''",
        "'079'": "''",
        "'0079'": "''",
        "'000'": "''",
        "'0'": "''",
        "' 79 '": "''",
        "'CWE-79'": "''",
        "'cwe-79'": "''",
        "'CWE-079'": "''",
        "'CWE_79'": "''",
        "'CWE 79'": "''",
        "'CWE-79: XSS'": "''",
        "'79abc'": "''",
        "'abc'": "''",
        "'CWE-'": "''",
        "'CWE ID 079'": "'79'",
        "'[2] CWE ID 089, CWE ID 0022'": "'89'",
        "'CWE:079'": "''",
        "'xCWE-79'": "''",
        "['CWE-79']": 'raises TypeError',
    },
    ('cwe', 'gitlab._cwe'): {
        'None': "''",
        "''": "''",
        '0': "'0'",
        '79': "'79'",
        '-1': "''",
        'True': "''",
        "'79'": "'79'",
        "'079'": "'079'",
        "'0079'": "'0079'",
        "'000'": "'000'",
        "'0'": "'0'",
        "' 79 '": "'79'",
        "'CWE-79'": "'79'",
        "'cwe-79'": "'79'",
        "'CWE-079'": "'079'",
        "'CWE_79'": "''",
        "'CWE 79'": "''",
        "'CWE-79: XSS'": "''",
        "'79abc'": "''",
        "'abc'": "''",
        "'CWE-'": "''",
        "'CWE ID 079'": "''",
        "'[2] CWE ID 089, CWE ID 0022'": "''",
        "'CWE:079'": "''",
        "'xCWE-79'": "''",
        "['CWE-79']": "''",
    },
    ('cwe', 'kics._cwe'): {
        'None': "''",
        "''": "''",
        '0': "''",
        '79': "'79'",
        '-1': "''",
        'True': "''",
        "'79'": "'79'",
        "'079'": "'079'",
        "'0079'": "'0079'",
        "'000'": "'000'",
        "'0'": "'0'",
        "' 79 '": "'79'",
        "'CWE-79'": "'79'",
        "'cwe-79'": "'79'",
        "'CWE-079'": "'079'",
        "'CWE_79'": "''",
        "'CWE 79'": "''",
        "'CWE-79: XSS'": "''",
        "'79abc'": "''",
        "'abc'": "''",
        "'CWE-'": "''",
        "'CWE ID 079'": "''",
        "'[2] CWE ID 089, CWE ID 0022'": "''",
        "'CWE:079'": "''",
        "'xCWE-79'": "''",
        "['CWE-79']": "''",
    },
    ('cwe', 'nessus._CWE_XREF.match'): {
        'None': 'raises TypeError',
        "''": 'None',
        '0': 'raises TypeError',
        '79': 'raises TypeError',
        '-1': 'raises TypeError',
        'True': 'raises TypeError',
        "'79'": 'None',
        "'079'": 'None',
        "'0079'": 'None',
        "'000'": 'None',
        "'0'": 'None',
        "' 79 '": 'None',
        "'CWE-79'": 'None',
        "'cwe-79'": 'None',
        "'CWE-079'": 'None',
        "'CWE_79'": 'None',
        "'CWE 79'": 'None',
        "'CWE-79: XSS'": 'None',
        "'79abc'": 'None',
        "'abc'": 'None',
        "'CWE-'": 'None',
        "'CWE ID 079'": 'None',
        "'[2] CWE ID 089, CWE ID 0022'": 'None',
        "'CWE:079'": "'079'",
        "'xCWE-79'": 'None',
        "['CWE-79']": 'raises TypeError',
    },
    ('cwe', 'osv._CWE_RE.search'): {
        'None': 'raises TypeError',
        "''": 'None',
        '0': 'raises TypeError',
        '79': 'raises TypeError',
        '-1': 'raises TypeError',
        'True': 'raises TypeError',
        "'79'": 'None',
        "'079'": 'None',
        "'0079'": 'None',
        "'000'": 'None',
        "'0'": 'None',
        "' 79 '": 'None',
        "'CWE-79'": "'79'",
        "'cwe-79'": "'79'",
        "'CWE-079'": "'079'",
        "'CWE_79'": 'None',
        "'CWE 79'": 'None',
        "'CWE-79: XSS'": "'79'",
        "'79abc'": 'None',
        "'abc'": 'None',
        "'CWE-'": 'None',
        "'CWE ID 079'": 'None',
        "'[2] CWE ID 089, CWE ID 0022'": 'None',
        "'CWE:079'": 'None',
        "'xCWE-79'": 'None',
        "['CWE-79']": 'raises TypeError',
    },
    ('cwe', 'sarif inline CWE-(\\d+)'): {
        'None': "''",
        "''": "''",
        '0': "''",
        '79': "''",
        '-1': "''",
        'True': "''",
        "'79'": "''",
        "'079'": "''",
        "'0079'": "''",
        "'000'": "''",
        "'0'": "''",
        "' 79 '": "''",
        "'CWE-79'": "'79'",
        "'cwe-79'": "'79'",
        "'CWE-079'": "'079'",
        "'CWE_79'": "''",
        "'CWE 79'": "''",
        "'CWE-79: XSS'": "'79'",
        "'79abc'": "''",
        "'abc'": "''",
        "'CWE-'": "''",
        "'CWE ID 079'": "''",
        "'[2] CWE ID 089, CWE ID 0022'": "''",
        "'CWE:079'": "''",
        "'xCWE-79'": "'79'",
        "['CWE-79']": "'79'",
    },
    ('cwe', 'sarif._cwe_from_relationships'): {
        'None': "''",
        "''": "''",
        '0': "''",
        '79': "''",
        '-1': "''",
        'True': "''",
        "'79'": "''",
        "'079'": "''",
        "'0079'": "''",
        "'000'": "''",
        "'0'": "''",
        "' 79 '": "''",
        "'CWE-79'": "'79'",
        "'cwe-79'": "'79'",
        "'CWE-079'": "'079'",
        "'CWE_79'": "''",
        "'CWE 79'": "''",
        "'CWE-79: XSS'": "''",
        "'79abc'": "''",
        "'abc'": "''",
        "'CWE-'": "''",
        "'CWE ID 079'": "''",
        "'[2] CWE ID 089, CWE ID 0022'": "''",
        "'CWE:079'": "''",
        "'xCWE-79'": "''",
        "['CWE-79']": "''",
    },
    ('cwe', 'sast_common.cwe_number'): {
        'None': "''",
        "''": "''",
        '0': "''",
        '79': "'79'",
        '-1': "''",
        'True': "''",
        "'79'": "'79'",
        "'079'": "'79'",
        "'0079'": "'79'",
        "'000'": "''",
        "'0'": "''",
        "' 79 '": "'79'",
        "'CWE-79'": "'79'",
        "'cwe-79'": "'79'",
        "'CWE-079'": "'79'",
        "'CWE_79'": "'79'",
        "'CWE 79'": "'79'",
        "'CWE-79: XSS'": "'79'",
        "'79abc'": "'79'",
        "'abc'": "''",
        "'CWE-'": "''",
        "'CWE ID 079'": "''",
        "'[2] CWE ID 089, CWE ID 0022'": "''",
        "'CWE:079'": "''",
        "'xCWE-79'": "''",
        "['CWE-79']": "''",
    },
    ('json read', 'fields.load_json_lenient'): {
        'object': "{'a': 1}",
        'array': "[1, 'x']",
        'null': 'None',
        'empty': "'ParseError: r.json: not valid JSON'",
        'blank': "'ParseError: r.json: not valid JSON'",
        'byte order mark': "{'a': 1}",
        'two byte order marks': "'ParseError: r.json: not valid JSON'",
        'byte that is not UTF-8': "{'a': 'xy'}",
        'latin-1 text': "{'a': 'caf'}",
        'UTF-16 with its mark': "{'a': 1}",
        'not JSON': "'ParseError: r.json: not valid JSON'",
        'cut': "'ParseError: r.json: not valid JSON'",
        'text stream': "{'a': 1}",
        'text stream, not JSON': "'ParseError: r.json: not valid JSON'",
    },
    ('list', 'fields.as_array'): {
        'None': '[]',
        "''": '[]',
        "' x '": '[]',
        '0': '[]',
        'False': '[]',
        '[]': '[]',
        '{}': '[]',
        "['a']": "['a']",
        "' '": '[]',
        "'x'": '[]',
        '1.5': '[]',
        '(1,)': '[]',
        "'cve-2024-1234'": '[]',
        "'CVE-2024-1234'": '[]',
        "' Cve-2024-1234 '": '[]',
    },
    ('list', 'nuclei._as_list'): {
        'None': '[]',
        "''": '[]',
        "' x '": "[' x ']",
        '0': '[0]',
        'False': '[False]',
        '[]': '[]',
        '{}': '[{}]',
        "['a']": "['a']",
        "' '": "[' ']",
        "'x'": "['x']",
        '1.5': '[1.5]',
        '(1,)': '[(1,)]',
        "'cve-2024-1234'": "['cve-2024-1234']",
        "'CVE-2024-1234'": "['CVE-2024-1234']",
        "' Cve-2024-1234 '": "[' Cve-2024-1234 ']",
    },
    ('list', 'sast_common.as_list'): {
        'None': '[]',
        "''": "['']",
        "' x '": "[' x ']",
        '0': '[]',
        'False': '[]',
        '[]': '[]',
        '{}': '[]',
        "['a']": "['a']",
        "' '": "[' ']",
        "'x'": "['x']",
        '1.5': '[]',
        '(1,)': '[]',
        "'cve-2024-1234'": "['cve-2024-1234']",
        "'CVE-2024-1234'": "['CVE-2024-1234']",
        "' Cve-2024-1234 '": "[' Cve-2024-1234 ']",
    },
    ('package tags', 'fields.package_tags'): {
        'None, None': '[]',
        "'', ''": '[]',
        "'npm', ''": "['ecosystem:npm']",
        "'npm', None": "['ecosystem:npm']",
        "'', '@scope'": "['purl-namespace:@scope']",
        "'maven', 'org.x'": "['ecosystem:maven', 'purl-namespace:org.x']",
        "' pypi ', ' ns '": "['ecosystem: pypi ', 'purl-namespace: ns ']",
        '0, 0': '[]',
        "'PyPI', 'A/B'": "['ecosystem:PyPI', 'purl-namespace:A/B']",
    },
    ('same identity', 'identity.collapse_same_identity'): {
        'empty': '[]',
        'one': "['a:High:t::None']",
        'low then high': "['a:High:second::None']",
        'high then low': "['a:High:first::None']",
        'equal severity': "['a:High:second::None']",
        'equal severity reversed': "['a:High:second::None']",
        'three severities': "['a:Critical:c::None']",
        'unknown severity vs Info': "['a:Info:info::None']",
        'unknown severity vs Low': "['a:Low:low::None']",
        'versions differ': "['a:High:v:1.0:None']",
        'same version twice': "['a:High:v:1.0:None']",
        'blank uid twice': "[':High:y::None']",
        'two identities, out of order': "['a:High:a1::None', 'b:High:b2::None']",
        'line tie-break': "['a:High:t::7']",
        'description tie-break': "[('a:High:t::None', 'z', None)]",
        'evidence tie-break': "[('a:High:t::None', '', {'evidence': 'b'})]",
        'many evidence values': "[('a:Low:t::None', '', {'evidence': 'e0'})]",
        'none uid': "['None:High:y::None']",
    },
    ('same identity', 'identity.merge_same_identity'): {
        'empty': '[]',
        'one': "['a:High:t::None']",
        'low then high': "['a:High:second::None']",
        'high then low': "['a:High:first::None']",
        'equal severity': "['a:High:second::None']",
        'equal severity reversed': "['a:High:second::None']",
        'three severities': "['a:Critical:c::None']",
        'unknown severity vs Info': "['a:Info:info::None']",
        'unknown severity vs Low': "['a:Low:low::None']",
        'versions differ': "[('a:High:v:2.0:None', 'Reported at versions: 1.0, 2.0.', None)]",
        'same version twice': "['a:High:v:1.0:None']",
        'blank uid twice': "[':High:y::None']",
        'two identities, out of order': "['a:High:a1::None', 'b:High:b2::None']",
        'line tie-break': "['a:High:t::7']",
        'description tie-break': "[('a:High:t::None', 'z', None)]",
        'evidence tie-break': "[('a:High:t::None', '', {'evidence': 'b'})]",
        'many evidence values': "[('a:Low:t::None', '', {'evidence': 'e0'})]",
        'none uid': "['None:High:y::None']",
    },
    ('same identity', 'identity.one_per_identity'): {
        'empty': '[]',
        'one': "['a:High:t::None']",
        'low then high': "['a:High:second::None']",
        'high then low': "['a:High:first::None']",
        'equal severity': "['a:High:first::None']",
        'equal severity reversed': "['a:High:second::None']",
        'three severities': "['a:Critical:c::None']",
        'unknown severity vs Info': "['a:Info:info::None']",
        'unknown severity vs Low': "['a:Low:low::None']",
        'versions differ': "['a:High:v:1.0:None']",
        'same version twice': "['a:High:v:1.0:None']",
        'blank uid twice': "[':Low:x::None', ':High:y::None']",
        'two identities, out of order': "['b:High:b2::None', 'a:High:a1::None']",
        'line tie-break': "['a:High:t::None']",
        'description tie-break': "[('a:High:t::None', 'z', None)]",
        'evidence tie-break': "[('a:High:t::None', '', {'evidence': 'b'})]",
        'many evidence values': "[('a:Low:t::None', '', {'evidence': 'e0'})]",
        'none uid': "['None:Low:x::None', 'None:High:y::None']",
    },
    ('same identity', 'zap.collapse_same_identity'): {
        'empty': '[]',
        'one': "['a:High:t::None']",
        'low then high': "[('a:High:second::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'high then low': "[('a:High:first::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'equal severity': "[('a:High:second::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'equal severity reversed': "[('a:High:second::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'three severities': "[('a:Critical:c::None', '\\n\\n**3 instances** of this alert on this request.', None)]",
        'unknown severity vs Info': "[('a:Info:info::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'unknown severity vs Low': "[('a:Low:low::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'versions differ': "[('a:High:v:1.0:None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'same version twice': "[('a:High:v:1.0:None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'blank uid twice': "[(':High:y::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
        'two identities, out of order': "[('b:High:b2::None', '\\n\\n**2 instances** of this alert on this request.', None), 'a:High:a1::None']",
        'line tie-break': "[('a:High:t::None', '\\n\\n**3 instances** of this alert on this request.', None)]",
        'description tie-break': "[('a:High:t::None', 'z\\n\\n**2 instances** of this alert on this request.', None)]",
        'evidence tie-break': "[('a:High:t::None', '\\n\\n**3 instances** of this alert on this request.\\nEvidence:\\n- `a`\\n- `b`', None)]",
        'many evidence values': "[('a:Low:t::None', '\\n\\n**7 instances** of this alert on this request.\\nEvidence:\\n- `e0`\\n- `e1`\\n- `e2`\\n- `e3`\\n- `e4`\\n- `e5`\\n- `e6`', {'evidence': 'e6'})]",
        'none uid': "[('None:High:y::None', '\\n\\n**2 instances** of this alert on this request.', None)]",
    },
    ('severity read', 'bandit._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Info'",
        "'CRITICAL'": "'Info'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'burp._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Info'",
        "'CRITICAL'": "'Info'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'checkov._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'cyclonedx._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'gitlab._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'gosec._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Info'",
        "'CRITICAL'": "'Info'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'grype._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'kics._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'nessus._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'High'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'npm_audit._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Info'",
        "'moderate'": "'Medium'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'nuclei._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'openvas._THREAT'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'osv._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Medium'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Low'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'owasp_dep_check._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Medium'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'sarif._LEVELS'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Info'",
        "'CRITICAL'": "'Info'",
        "' High '": "'Info'",
        "'Medium'": "'Info'",
        "'moderate'": "'Info'",
        "'low'": "'Info'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Medium'",
        "'error'": "'High'",
        "'note'": "'Low'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'sarif._PROBLEM_SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Medium'",
        "'error'": "'Critical'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'semgrep_json._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Low'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Medium'",
        "'error'": "'High'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'snyk._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'sonarqube._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'High'",
        "'CRITICAL'": "'High'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'trivy._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'Info'",
        "'4.5'": "'Info'",
    },
    ('severity read', 'zap._RISK'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': "'Info'",
        "'critical'": "'Info'",
        "'CRITICAL'": "'Info'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Info'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": "'Info'",
        "'error'": "'Info'",
        "'note'": "'Info'",
        "'trace'": "'Info'",
        "'false positive'": "'Info'",
        '3': "'High'",
        "'4.5'": "'Info'",
    },
    ('severity words', 'bandit._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": 'None',
        "'CRITICAL'": 'None',
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": 'None',
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'burp._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": 'None',
        "'CRITICAL'": 'None',
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": "'Info'",
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'checkov._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'cyclonedx._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": "'Info'",
        "'unknown'": "'Info'",
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'gitlab._SEVERITY'): {
        'None': "'Info'",
        "''": "'Info'",
        "' '": "'Info'",
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": "'Info'",
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'gosec._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": 'None',
        "'CRITICAL'": 'None',
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": 'None',
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'grype._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": 'None',
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'kics._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": "'Info'",
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'nessus._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': "'Info'",
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": 'None',
        "'informational'": 'None',
        "'none'": "'Info'",
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': "'High'",
        "'4.5'": 'None',
    },
    ('severity words', 'npm_audit._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": 'None',
        "'moderate'": "'Medium'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'nuclei._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": "'Info'",
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'openvas._THREAT'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": 'None',
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": "'Info'",
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'osv._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Medium'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": "'Low'",
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'owasp_dep_check._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": "'Medium'",
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": "'Info'",
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'sarif._LEVELS'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": 'None',
        "'CRITICAL'": 'None',
        "' High '": 'None',
        "'Medium'": 'None',
        "'moderate'": 'None',
        "'low'": 'None',
        "'info'": 'None',
        "'informational'": 'None',
        "'none'": "'Info'",
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": "'Medium'",
        "'error'": "'High'",
        "'note'": "'Low'",
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'sarif._PROBLEM_SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": 'None',
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": "'Medium'",
        "'error'": "'Critical'",
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'semgrep_json._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Low'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": "'Medium'",
        "'error'": "'High'",
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'snyk._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'sonarqube._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'High'",
        "'CRITICAL'": "'High'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'trivy._SEVERITY'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': 'None',
        "'critical'": "'Critical'",
        "'CRITICAL'": "'Critical'",
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": 'None',
        "'none'": 'None',
        "'unknown'": "'Info'",
        "'negligible'": "'Info'",
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': 'None',
        "'4.5'": 'None',
    },
    ('severity words', 'zap._RISK'): {
        'None': 'None',
        "''": 'None',
        "' '": 'None',
        '0': "'Info'",
        "'critical'": 'None',
        "'CRITICAL'": 'None',
        "' High '": "'High'",
        "'Medium'": "'Medium'",
        "'moderate'": 'None',
        "'low'": "'Low'",
        "'info'": "'Info'",
        "'informational'": "'Info'",
        "'none'": 'None',
        "'unknown'": 'None',
        "'negligible'": 'None',
        "'warning'": 'None',
        "'error'": 'None',
        "'note'": 'None',
        "'trace'": 'None',
        "'false positive'": 'None',
        '3': "'High'",
        "'4.5'": 'None',
    },
    ('text', 'fields.text'): {
        'None': "''",
        "''": "''",
        "' x '": "'x'",
        '0': "'0'",
        'False': "'False'",
        '[]': "'[]'",
        '{}': "'{}'",
        "['a']": '"[\'a\']"',
        "' '": "''",
        "'x'": "'x'",
        '1.5': "'1.5'",
        '(1,)': "'(1,)'",
        "'cve-2024-1234'": "'cve-2024-1234'",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "' Cve-2024-1234 '": "'Cve-2024-1234'",
    },
    ('text', 'snyk_code._text'): {
        'None': "''",
        "''": "''",
        "' x '": "'x'",
        '0': "''",
        'False': "''",
        '[]': "''",
        '{}': "''",
        "['a']": "''",
        "' '": "''",
        "'x'": "'x'",
        '1.5': "''",
        '(1,)': "''",
        "'cve-2024-1234'": "'cve-2024-1234'",
        "'CVE-2024-1234'": "'CVE-2024-1234'",
        "' Cve-2024-1234 '": "'Cve-2024-1234'",
    },
    ('xml child text', 'fields.xml_child_text'): {
        'no child': "''",
        'empty child': "''",
        'empty pair': "''",
        'blank child': "''",
        'padded child': "'x'",
        'zero child': "'0'",
        'newlines': "'x\\n  y'",
        'nested element only': "''",
        'text then element': "'lead'",
        'two children': "'first'",
        'deeper path': "'deep'",
        'cdata-like': "'<b> x'",
    },
}


class HelperGridTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.actual = compute()

    def test_no_copy_or_input_went_missing(self):
        self.assertEqual(sorted(self.actual), sorted(EXPECTED), 'a helper copy was added or removed: regenerate')

    def test_every_copy_gives_its_pinned_output_on_every_input(self):
        for key, expected in sorted(EXPECTED.items()):
            actual = self.actual.get(key, {})
            for label, want in expected.items():
                with self.subTest(helper=key[0], copy=key[1], input=label):
                    self.assertEqual(actual.get(label), want)

    def test_the_grid_has_the_inputs_the_task_asked_for(self):
        labels = {label for label, _ in VALUES}
        for needed in ('None', "''", "' x '", '0', '[]', '{}'):
            self.assertIn(needed, labels)
        self.assertIn("'cve-2024-1234'", labels)
        self.assertIn("'CVE-2024-1234'", labels)
        cwe_labels = {label for label, _ in CWE_VALUES}
        self.assertTrue({"'79'", "'079'", "'0079'"} <= cwe_labels)

    def test_shared_functions_are_one_object_in_every_module_that_uses_them(self):
        """A module that quietly grew its own copy of a "shared" function would escape the merge grid."""
        for helper, users in MERGE_USERS.items():
            owner = mod(helper.split('.')[0])
            name = MERGE_FUNCTION_NAMES[helper]
            for user in users:
                with self.subTest(helper=helper, module=user):
                    self.assertIs(getattr(mod(user), name), getattr(owner, name))

    def test_every_former_copy_is_the_shared_reader_now(self):
        """PARSE-10 part 2: a module that used a copy holds `fields.py`'s object, so the grid above pins what it reads.

        One that grew its own copy again would read what the grid never sees.
        """
        fields = mod('fields')
        for name, users in FIELD_USERS.items():
            for user, local_name in users.items():
                with self.subTest(helper=f'fields.{name}', module=user):
                    self.assertIs(getattr(mod(user), local_name), getattr(fields, name))

    def test_a_moved_helper_has_no_second_home(self):
        """PARSE-10 parts 2 and 3: the modules a helper moved out of hold no copy of it any more."""
        for module, names in FORMER_COPIES.items():
            for name in names:
                with self.subTest(module=module, name=name):
                    self.assertFalse(hasattr(mod(module), name))


def render_expected(grid):
    lines = ['EXPECTED = {']
    for key in sorted(grid):
        lines.append(f'    {key!r}: {{')
        lines += [f'        {label!r}: {value!r},' for label, value in grid[key].items()]
        lines.append('    },')
    lines.append('}')
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        path = __file__
        with open(path, encoding='utf-8') as fh:
            text = fh.read()
        head, _, rest = text.partition('EXPECTED = {')
        tail = rest[rest.index('\n}\n') + 3:]
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(head + render_expected(compute()) + tail)
    else:
        print('usage: python -m tests.test_parse_10_helper_grid --write')
