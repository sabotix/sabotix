"""Nuclei output (`-jsonl`, `-json-export`): template matches. DefectDojo scan_type "Nuclei Scan".

Accepted shapes: JSON Lines (one result per line, what `-jsonl` and `-j` write),
a JSON array (`-json-export`), and one pretty-printed result object. Older
Nuclei spelled the keys `templateID`, `matched` and `matcher_name`.

Identity: template id + matcher (or extractor) name + where it matched, as
scheme://host:port/path with no query, plus the fuzzing parameter for a DAST
fuzzing result. The query carries the payload Nuclei sent, often with a
one-off OAST host, so it is evidence (`dast_evidence.uri`), not identity. The
same template on two hosts is two findings; the same result reported twice in
one run is one.

Completeness: none. JSON Lines has no envelope or run record, and Nuclei writes
results as it finds them, so a run that died halfway looks like a short clean
run. A Nuclei report never closes findings (organizer decision, 2026-09-29).
Empty output is how `-jsonl` reports a clean run, so it is accepted as a report
with no findings that also cannot close anything.
"""
import json
import re

from . import ParseError
from .base import ParsedFinding, read_text
from .fields import CVE_ID
from .dast_evidence_mask import mask_dast_findings
from .identity import collapse_same_identity
from .report_reading import ReportRead, SinglePassParser, bounded, url_location
from .severity_words import SeverityWords
from .zap import _dast_evidence

_SEVERITY = SeverityWords('NucleiParser', {
    'critical': 'Critical',
    'high': 'High',
    'medium': 'Medium',
    'low': 'Low',
    'info': 'Info',
    # A template author's "not rated"; deliberate, not an unknown word.
    'unknown': 'Info',
})

_HTTP_METHOD = re.compile(r'^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s')
_NO_RUN_RECORD = ('Nuclei output has no run record, so it cannot show the scan finished; '
                  'a Nuclei report never closes findings')


def _first(item, *keys):
    for key in keys:
        value = item.get(key)
        if value not in (None, ''):
            return value
    return ''


def _as_list(value):
    if value in (None, ''):
        return []
    return value if isinstance(value, list) else [value]


def _load(text):
    """The result objects in `text`, in order. Raises ParseError."""
    stripped = text.strip()
    if stripped.startswith('['):
        try:
            items = json.loads(stripped)
        except ValueError as exc:
            raise ParseError(f'not valid JSON: {exc}') from exc
        return items
    if not stripped.startswith('{'):
        raise ParseError('neither JSON Lines nor a JSON array — not Nuclei output')
    items = []
    for number, line in enumerate(stripped.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            items.append(json.loads(line))
        except ValueError as exc:
            if number == 1:
                try:  # one pretty-printed result
                    return [json.loads(stripped)]
                except ValueError:
                    pass
            raise ParseError(f'line {number} is not valid JSON: {exc}') from exc
    return items


class NucleiParser(SinglePassParser):
    def _read(self, file_obj, filename, *, log):
        text = read_text(file_obj)
        if not text.strip():
            return ReportRead(format_valid=True, scan_complete=None,
                              diagnostics=['Nuclei wrote no results. ' + _NO_RUN_RECORD], coverage={'results': 0})
        items = _load(text)
        if not isinstance(items, list):
            raise ParseError('not a list of Nuclei results')

        tally = _SEVERITY.tally()
        findings = []
        for index, item in enumerate(items):
            if not isinstance(item, dict) or not isinstance(item.get('info'), dict) \
                    or not _first(item, 'template-id', 'templateID'):
                raise ParseError(f'result {index + 1} has no template id and info block — not Nuclei output')
            if not _first(item, 'matched-at', 'matched', 'url', 'host'):
                raise ParseError(f'result {index + 1} does not say where it matched — not Nuclei output')
            findings.append(_finding(item, tally))
        findings = mask_dast_findings(collapse_same_identity(findings))  # DAST-11
        if log:
            tally.flush(filename)
        return ReportRead(findings=findings, format_valid=True, scan_complete=None,
                          diagnostics=[_NO_RUN_RECORD], coverage={'results': len(items)})


def _finding(item, tally):
    info = item['info']
    template_id = str(_first(item, 'template-id', 'templateID')).strip()
    matched = str(_first(item, 'matched-at', 'matched', 'url', 'host')).strip()
    location = url_location(matched)
    matcher = str(_first(item, 'matcher-name', 'matcher_name', 'extractor-name', 'extractor_name')).strip()
    fuzz_param = str(_first(item, 'fuzzing_parameter', 'fuzzing-parameter')).strip()

    classification = info.get('classification') if isinstance(info.get('classification'), dict) else {}
    cves = [str(c).strip().upper() for c in _as_list(classification.get('cve-id'))]
    cves = [c for c in cves if CVE_ID.match(c)]
    cwe = ''
    if not cves:  # OWASP-06: a CVE's CWE is the vendor's weakness, not ours
        for raw in _as_list(classification.get('cwe-id')):
            number = str(raw).strip().upper().removeprefix('CWE-')
            if number.isdigit():
                cwe = number
                break
    cvss_score = None
    if str(classification.get('cvss-metrics') or '').startswith('CVSS:3'):
        try:
            cvss_score = float(classification.get('cvss-score'))
        except (TypeError, ValueError):
            cvss_score = None

    request = str(item.get('request') or '')
    method_match = _HTTP_METHOD.match(request)
    method = str(_first(item, 'fuzzing_method')) or (method_match.group(1) if method_match else '')

    parts = [str(info.get('description') or '').strip()]
    parts.append(f'**Template:** {template_id}' + (f' ({matcher})' if matcher else ''))
    parts.append(f'**Matched at:** {bounded(matched, 2048)}')
    if len(cves) > 1:
        parts.append(f"**CVEs:** {', '.join(cves)}")
    extracted = [str(v) for v in _as_list(item.get('extracted-results'))]
    if extracted:
        parts.append('**Extracted:** ' + bounded(', '.join(extracted), 2000))
    template_tags = [str(t) for t in _as_list(info.get('tags'))]
    if template_tags:
        parts.append(f"**Template tags:** {', '.join(template_tags)}")
    curl = str(item.get('curl-command') or '').strip()

    identity = [template_id, matcher, location] + ([fuzz_param] if fuzz_param else [])
    return ParsedFinding(
        title=str(info.get('name') or template_id).strip(),
        severity=tally.read(info.get('severity')),
        description='\n'.join(p for p in parts if p),
        mitigation=str(info.get('remediation') or '').strip(),
        steps_to_reproduce=f'```\n{bounded(curl, 4000)}\n```' if curl else '',
        refs='\n'.join(str(r).strip() for r in _as_list(info.get('reference')) if str(r).strip()),
        file_path=location,
        cve=cves[0] if cves else '',
        cwe=cwe,
        cvssv3_score=cvss_score,
        unique_id_from_tool='|'.join(identity),
        endpoint_method=method,
        endpoint_param=fuzz_param,
        dast_evidence=_dast_evidence(uri=matched, method=method, param=fuzz_param,
                                     evidence='\n'.join(extracted), request=item.get('request'),
                                     response=item.get('response')),
        # Template tags stay in the description: a template tagged "secret" or
        # "license" must not move the finding into another scan class.
        tags=['nuclei', 'dast'],
    )
