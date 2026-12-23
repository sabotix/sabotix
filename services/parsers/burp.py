"""Burp Suite XML export ("Report selected issues" → XML). DefectDojo scan_type "Burp Scan".

`<issues burpVersion=...>` with one `<issue>` per reported issue: `type` (Burp's
numeric issue type), `name`, `host` (scheme://host[:port], with an `ip`
attribute), `path`, `location` (the path plus the insertion point, e.g.
`/search [q URL parameter]`), `severity`, `confidence`, and HTML text:
`issueBackground`, `issueDetail`, `remediationBackground`, `remediationDetail`,
`references`, `vulnerabilityClassifications`. The export carries an internal
DTD, which `xml_stream` allows because it declares no entities.

Identity: issue type + host + location. `serialNumber` is not used: Burp
numbers issues afresh in every export. Every extension-generated issue shares
type 0x08000000 (134217728), so for those the issue name is part of the
identity too; for Burp's own checks the type already names the issue.

The HTML is kept as Burp wrote it. It is data: the finding page sanitises
descriptions when it renders them (`safe_html`, `format_dd_text`).

Completeness: none. The export holds the issues someone selected, not a whole
scan, so a Burp report never closes findings (organizer decision, 2026-09-29).
"""
import base64
import re

from . import ParseError
from .base import ParsedFinding
from .fields import xml_child_text as _text
from .dast_evidence_mask import mask_dast_findings
from .dast_exchange import base64_text, exchange_text
from .identity import collapse_same_identity
from .report_reading import ReportRead, SinglePassParser, url_location
from .severity_words import SeverityWords
from .xml_stream import iter_xml, local_name, release
from .zap import _dast_evidence

_SEVERITY = SeverityWords('BurpParser', {
    'high': 'High',
    'medium': 'Medium',
    'low': 'Low',
    'information': 'Info',
    'info': 'Info',
    # Set by a tester in Burp; the finding stays, at Info, for review here.
    'false positive': 'Info',
})

#: Burp's issue type for every extension-generated (and BCheck) issue.
EXTENSION_ISSUE_TYPE = '134217728'

_PARAM = re.compile(r'\[([^\[\]]+)\]\s*$')
_CWE = re.compile(r'CWE-(\d+)')
_HREF = re.compile(r'''href\s*=\s*["'](https?://[^"'\s<>]+)["']''', re.IGNORECASE)
_NOT_EXPORT_WIDE = ("Burp's XML export holds the issues selected for export, not a whole scan; "
                    "a Burp report never closes findings")


class BurpParser(SinglePassParser):
    def _read(self, file_obj, filename, *, log):
        tally = _SEVERITY.tally()
        findings = []
        root_tag = None
        for event, elem, parent in iter_xml(file_obj):
            if parent is None:
                if event == 'start':
                    root_tag = local_name(elem.tag)
                    if root_tag != 'issues':
                        raise ParseError(f'XML root is <{root_tag}>, expected <issues> — not a Burp XML export')
                continue
            if event == 'end' and local_name(elem.tag) == 'issue' and local_name(parent.tag) == 'issues':
                findings.append(_finding(elem, tally))
                release(elem, parent)
        findings = mask_dast_findings(collapse_same_identity(findings))  # DAST-11
        if log:
            tally.flush(filename)
        return ReportRead(findings=findings, format_valid=True, scan_complete=None,
                          diagnostics=[_NOT_EXPORT_WIDE], coverage={'issues': len(findings)})


def _request_method(issue):
    for request in issue.iter('request'):
        method = (request.get('method') or '').strip().upper()
        if method:
            return method
        if (request.get('base64') or '').lower() == 'true' and request.text:
            try:
                first = base64.b64decode(request.text.strip(), validate=False)[:64].decode('latin-1')
            except (ValueError, TypeError):
                continue
            word = first.split(' ', 1)[0].upper()
            if word.isalpha():
                return word
    return ''


def _exchange(issue):
    """`(request, response)` text of the issue's first `<requestresponse>` (DAST-10), each '' when absent.

    Burp base64-encodes them (`base64="true"`); an element without that attribute holds plain text. An element that
    says base64 and is not stays empty: a guess at its text would be a bad thing to store."""
    pair = issue.find('requestresponse')
    scope = pair if pair is not None else issue
    texts = []
    for tag in ('request', 'response'):
        elem = scope.find(tag)
        raw = elem.text if elem is not None and elem.text else ''
        if elem is not None and (elem.get('base64') or '').strip().lower() == 'true':
            texts.append(base64_text(raw))
        else:
            texts.append(exchange_text(raw))
    return texts[0], texts[1]


def _finding(issue, tally):
    issue_type = _text(issue, 'type')
    name = _text(issue, 'name')
    host_elem = issue.find('host')
    host = (host_elem.text or '').strip() if host_elem is not None and host_elem.text else ''
    if not (issue_type or name) or not host:
        raise ParseError('an <issue> has no <type>/<name> or no <host> — not a Burp XML export')

    origin = url_location(host).rstrip('/') if '://' in host else host.lower()
    path = _text(issue, 'path')
    location = _text(issue, 'location') or path
    param_match = _PARAM.search(location)
    param = param_match.group(1).strip() if param_match else ''
    url = url_location(origin + (path or '/'))
    method = _request_method(issue)
    confidence = _text(issue, 'confidence')
    ip = (host_elem.get('ip') or '').strip()
    request, response = _exchange(issue)

    identity = [issue_type or name]
    if issue_type == EXTENSION_ISSUE_TYPE or not issue_type:
        identity.append(name)
    identity += [origin, location]

    header = [f'**URL:** {url}', f'**Location:** {location}']
    if confidence:
        header.append(f'**Confidence:** {confidence}')
    if ip:
        header.append(f'**Host IP:** {ip}')
    sections = ['\n'.join(header)]
    for title, tag in (('Issue detail', 'issueDetail'), ('Issue background', 'issueBackground')):
        body = _text(issue, tag)
        if body:
            sections.append(f'### {title}\n\n{body}')
    mitigation = '\n\n'.join(b for b in (_text(issue, 'remediationDetail'), _text(issue, 'remediationBackground')) if b)

    refs = []
    for href in _HREF.findall(_text(issue, 'references')):
        if href not in refs:
            refs.append(href)
    cwe_match = _CWE.search(_text(issue, 'vulnerabilityClassifications'))

    return ParsedFinding(
        title=name or f'Burp issue {issue_type}',
        severity=tally.read(_text(issue, 'severity')),
        description='\n\n'.join(sections),
        mitigation=mitigation,
        refs='\n'.join(refs),
        file_path=url,
        cwe=cwe_match.group(1) if cwe_match else '',
        unique_id_from_tool='|'.join(identity),
        endpoint_method=method,
        endpoint_param=param,
        dast_evidence=_dast_evidence(uri=url, method=method, param=param, request=request, response=response),
        tags=['burp', 'dast'],
    )
