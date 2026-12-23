"""Readers of report fields that several parsers share, one copy each (PARSE-10, part 2).

Each of these was a verbatim copy in every parser that uses it. They moved here unchanged, so every parser reads
exactly what it read before, and no identity moved (the identity lock and `tests/test_parse_10_helper_grid.py`,
which pins each helper on odd inputs and that every user module holds this module's object). A parser imports a
helper under the name its call sites already used (`_text`, `_list`), so no call site changed. Nothing here imports
a parser.

- `text`: gitlab, grype, npm_audit, pip_audit (as `_text`).
- `as_array`: gitlab, grype, npm_audit, pip_audit, snyk_code (as `_list`).
- `xml_child_text`: burp, nessus, openvas (as `_text`).
- `CVE_ID`: cyclonedx, nessus, nuclei, openvas.
- `package_tags`: dependency-check, gitlab, grype, npm_audit, pip_audit, trivy.
- `load_json_lenient`: the `parse` of snyk, sarif (and snyk_code's base, SARIF), trivy.

Copies that look alike but do not read alike stay where they are, under their own names. Making one of them read
like another changes a stored value, some of them an identity, so that is a task of its own with a production
check, not part of a move:

- Text. `snyk_code._text` reads only text: a number or a boolean is '' there, '5' or 'False' through `text`.
  `cyclonedx_xml._text` notes an element that holds elements and reads it as None (PARSE-09). `sonarqube._text`
  turns a rule's HTML into plain text.
- Arrays. `base.list_value` notes a value of the wrong type (PARSE-09) where `as_array` reads it as empty without a
  word. `sast_common.as_list` makes a string one label; `nuclei._as_list` makes any value but None and '' one item
  (0, False, {} too).
- CVE ids. `CVE_ID` is the whole value, upper case (`$` also takes a trailing newline). The prefix checks differ:
  trivy, dependency-check and osv take a case-sensitive `CVE-` prefix; gitlab, grype and pip_audit upper-case and
  take any `CVE-` prefix; snyk takes the first listed CVE unchecked. `cve` is one of Dependency-Check's hash fields.
  `services/cve_page_service.CVE_ID_RE` and `services/advisory_identity._CVE_RE` hold the same pattern outside the
  parsers.
- CWE numbers. `sast_common.cwe_number` reads an int and drops leading zeros (bandit, gosec, semgrep_json,
  sonarqube). SARIF keeps them: CodeQL's sample stores "022", "079", "089", and `cwe` is one of SARIF's hash fields,
  so reading them through `cwe_number` would give those findings new identities. gitlab and kics take digits after
  an optional `CWE-`, burp and osv search anywhere, nessus reads `CWE:n`, fortify `CWE ID n` without zeros.
- JSON. `base.load_json_report` (and `_counted`) decodes with U+FFFD, says why a report is not JSON and never raises;
  `load_json_lenient` is the legacy `parse` path of three parsers: `json.load` first, then undecodable bytes
  dropped, `ParseError` when it still is not JSON. snyk_code, universal and dependency-check read JSON their own way.
- Tags. osv tags a finding with the bare ecosystem (`pypi`), not `ecosystem:pypi`: another tag, not a copy.
"""
import json
import re

from . import ParseError
from .base import without_bom


def text(value) -> str:
    """A report value as trimmed text: '' for null, anything else through `str()` (0 is '0', False is 'False')."""
    return '' if value is None else str(value).strip()


def as_array(value) -> list:
    """A report field that should be an array; anything else reads as empty."""
    return value if isinstance(value, list) else []


def xml_child_text(elem, path) -> str:
    """The trimmed text of the first element at `path` under `elem`; '' when there is none or it holds no text.

    Only the text before a nested element counts (`<c>lead<i>x</i></c>` is 'lead'), as ElementTree reads it.
    """
    child = elem.find(path)
    return (child.text or '').strip() if child is not None and child.text else ''


#: A CVE id, the whole value, upper case: `CVE-2024-1234`. Use its `match`: `$` also accepts a trailing newline.
CVE_ID = re.compile(r'^CVE-\d{4}-\d{4,}$')


def package_tags(ecosystem, namespace='') -> list[str]:
    """`ecosystem:<ecosystem>` then `purl-namespace:<namespace>`, each only when it is set, as written.

    A parser adds these after its own tags. A reimport only adds tags to a stored finding, so the order and the
    text of these two are part of what the identity lock holds.
    """
    tags = []
    if ecosystem:
        tags.append(f'ecosystem:{ecosystem}')
    if namespace:
        tags.append(f'purl-namespace:{namespace}')
    return tags


def load_json_lenient(file_obj, filename):
    """The report as JSON, read the way the legacy `parse` of trivy, snyk and sarif reads it.

    `json.load` first. When that fails, the whole report again from the start, one leading UTF-8 byte order mark
    taken off and every byte that is not UTF-8 dropped (not replaced: this path predates `base.read_text`). Raises
    `ParseError` naming `filename` when it still is not JSON.
    """
    try:
        return json.load(file_obj)
    except Exception:
        file_obj.seek(0)
        try:
            return json.loads(without_bom(file_obj.read()).decode("utf-8", errors="ignore"))
        except Exception as exc:
            raise ParseError(f'{filename}: not valid JSON') from exc
