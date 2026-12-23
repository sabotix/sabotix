"""OpenVAS / Greenbone XML report (GSA "Download report" as XML, or a GMP
`get_reports_response`). DefectDojo scan_types "OpenVAS Parser" and "OpenVAS Parser v2".

The export nests the report: `<report ...><report id=...>` with, inside,
`<scan_run_status>` and `<results>`, one `<result>` per finding: `host` (an
address, with a `hostname` child), `port` (`22/tcp`, `general/tcp`), `nvt`
(`oid`, `name`, `solution`, `refs/ref[@type]`, `tags` as `key=value|...`),
`threat`, `severity` (a CVSS score) and `description` (what this host showed).
The report element also carries per-host details under another `<host>`,
which are not results and are not read. GVM's CSV export is not read here.

Identity: NVT OID + host address + port. When one NVT reports the same host and
port twice (two vulnerable Java runtimes on one host, `general/tcp`), only the
result text tells them apart, and a short hash of it is added to both.

Severity: from the score, through the one CVSS table (so 9.8 is Critical even
where GVM's threat word says High); from the threat word when there is no
usable score. `Log`, `Debug` and `False Positive` (an override) read as Info.
`cwe` is never set: GVM results name CVEs, whose CWE belongs to the vendor
(OWASP-06).

Completeness: `scan_run_status` "Done" is a finished scan and closes findings;
any other status is not; no status cannot close.
"""
from . import ParseError
from .base import ParsedFinding
from .fields import CVE_ID, xml_child_text as _text
from .dast_evidence_mask import mask_dast_findings
from .report_reading import ReportRead, SinglePassParser, bounded, disambiguate, short_hash
from .severity_words import SeverityWords, severity_from_cvss
from .xml_stream import iter_xml, local_name, release
from .zap import _dast_evidence

_THREAT = SeverityWords('OpenVASParser', {
    'critical': 'Critical',
    'high': 'High',
    'medium': 'Medium',
    'low': 'Low',
    'log': 'Info',
    'debug': 'Info',
    'false positive': 'Info',
})

_ROOTS = ('report', 'get_reports_response')
_NVT_TAGS = (('summary', 'Summary'), ('insight', 'Insight'), ('affected', 'Affected'),
             ('impact', 'Impact'), ('vuldetect', 'Detection'))


def _nvt_tags(text):
    tags = {}
    for part in (text or '').split('|'):
        key, sep, value = part.partition('=')
        if sep and key.strip():
            tags[key.strip()] = value.strip()
    return tags


class OpenVASParser(SinglePassParser):
    def _read(self, file_obj, filename, *, log):
        tally = _THREAT.tally()
        findings = []
        status = None
        results_seen = False
        root_seen = False
        try:
            for event, elem, parent in iter_xml(file_obj):
                tag = local_name(elem.tag)
                if parent is None:
                    if event == 'start':
                        root_seen = True
                        if tag not in _ROOTS:
                            raise ParseError(f'XML root is <{tag}>, expected <report> — '
                                             f'not a Greenbone/OpenVAS XML report')
                    continue
                if event != 'end':
                    continue
                parent_tag = local_name(parent.tag)
                if tag == 'result' and parent_tag == 'results':
                    findings.append(_finding(elem, tally))
                    release(elem, parent)
                elif tag == 'results':
                    results_seen = True
                elif tag == 'scan_run_status' and parent_tag == 'report' and status is None:
                    status = (elem.text or '').strip()
        except ParseError as exc:
            if not root_seen:
                raise ParseError(f'{exc}. An OpenVAS Parser upload is the XML report; '
                                 f'the CSV export is not read') from exc
            raise

        notes, complete = [], None
        if not results_seen:
            notes.append('the report has no <results> section')
        elif status is None:
            notes.append('the report does not state scan_run_status, so it cannot show the scan finished')
        elif status.lower() == 'done':
            complete = True
        else:
            complete = False
            notes.append(f'scan_run_status is {status!r}, not Done: the scan did not finish')
        findings = disambiguate(findings, lambda f: short_hash((f.dast_evidence or {}).get('evidence', '')))
        mask_dast_findings(findings)  # DAST-11: after the identity (it hashes the raw evidence)
        if log:
            tally.flush(filename)
        return ReportRead(findings=findings, format_valid=True, scan_complete=complete, diagnostics=notes,
                          coverage={'results': len(findings)})


def _finding(result, tally):
    nvt = result.find('nvt')
    oid = (nvt.get('oid') or '').strip() if nvt is not None else ''
    host_elem = result.find('host')
    address = (host_elem.text or '').strip() if host_elem is not None and host_elem.text else ''
    if not oid or not address:
        raise ParseError('a <result> has no NVT OID or no host — not a Greenbone/OpenVAS report')
    hostname = _text(host_elem, 'hostname')
    port = _text(result, 'port') or 'general/tcp'
    location = f'{address.lower()}:{port}' if port[:1].isdigit() else address.lower()

    severity = severity_from_cvss(_text(result, 'severity'))
    if severity is None:
        severity = tally.read(_text(result, 'threat'))

    refs = nvt.find('refs')
    ref_items = list(refs) if refs is not None else []
    cves = []
    urls = []
    for ref in ref_items:
        kind = (ref.get('type') or '').lower()
        value = (ref.get('id') or '').strip()
        if kind == 'cve' and CVE_ID.match(value.upper()) and value.upper() not in cves:
            cves.append(value.upper())
        elif kind == 'url' and value.startswith(('http://', 'https://')) and value not in urls:
            urls.append(value)

    cvss3 = None
    for sev in nvt.iter('severity'):
        if (sev.get('type') or '').startswith('cvss_base_v3'):
            try:
                cvss3 = float(_text(sev, 'score'))
            except ValueError:
                cvss3 = None
            break

    tags = _nvt_tags(_text(nvt, 'tags'))
    evidence = _text(result, 'description')
    title = _text(nvt, 'name') or _text(result, 'name') or f'NVT {oid}'
    facts = [f'**Host:** {address}' + (f' ({hostname})' if hostname else ''), f'**Port:** {port}',
             f'**NVT:** {oid}' + (f" ({_text(nvt, 'family')})" if _text(nvt, 'family') else '')]
    threat = _text(result, 'threat')
    score = _text(result, 'severity')
    if threat or score:
        facts.append(f'**Threat:** {threat or "-"} (score {score or "-"})')
    qod = _text(result, 'qod/value')
    if qod:
        facts.append(f'**QoD:** {qod}%')
    if cves:
        facts.append(f"**CVEs:** {', '.join(cves)}")
    parts = [f'**{label}:** {tags[key]}' for key, label in _NVT_TAGS if tags.get(key)]
    parts.append('\n'.join(facts))
    if evidence:
        parts.append(f'**Result:**\n```\n{bounded(evidence, 4000)}\n```')

    return ParsedFinding(
        title=title,
        severity=severity,
        description='\n\n'.join(parts),
        mitigation=_text(nvt, 'solution') or tags.get('solution', ''),
        refs='\n'.join(urls),
        file_path=location,
        cve=cves[0] if cves else '',
        cvssv3_score=cvss3,
        unique_id_from_tool=f'{oid}|{address.lower()}|{port}',
        dast_evidence=_dast_evidence(uri=location, evidence=evidence),
        tags=['openvas', 'dast'],
    )
