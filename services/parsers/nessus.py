"""Tenable Nessus `.nessus` export (NessusClientData_v2). DefectDojo scan_type "Tenable Scan".

`<Report>` holds one `<ReportHost name=...>` per scanned target: first its
`<HostProperties>` (`host-ip`, `host-fqdn`, `HOST_START`, `HOST_END`, ...), then
one `<ReportItem>` per plugin result, with `pluginID`, `port`, `protocol`,
`svc_name` and `severity` (0-4) as attributes and `synopsis`, `description`,
`solution`, `cve`, `see_also`, `xref`, `cvss3_base_score`, `plugin_output` as
children. Tenable's CSV export is a different format and is not read here.

Identity: plugin id + host + port/protocol. The host is the target as the scan
named it (`ReportHost@name`: an address or a host name), not a resolved
address, so a host keeps its findings when its address changes. The same plugin
on two hosts or two ports is two findings.

Severity: the `severity` attribute, Nessus's own rating; `risk_factor` when it
is absent. `cve` holds the first CVE the plugin lists; all of them are in the
description. `cwe` only when the plugin names no CVE (OWASP-06: a vendor CVE's
CWE describes the vendor's product, not our code).

Completeness: Nessus writes `HOST_END` when it finishes a host. A host without
it was not finished (a stopped or paused scan), and the report cannot close
findings; a report with no host at all cannot either.
"""
import re

from . import ParseError
from .base import ParsedFinding
from .fields import CVE_ID, xml_child_text as _text
from .dast_evidence_mask import mask_dast_findings
from .report_reading import ReportRead, SinglePassParser, bounded, disambiguate, short_hash
from .severity_words import SeverityWords
from .xml_stream import iter_xml, local_name, release
from .zap import _dast_evidence

_SEVERITY = SeverityWords('TenableNessusParser', {
    '0': 'Info', '1': 'Low', '2': 'Medium', '3': 'High', '4': 'Critical',
    # risk_factor, read when the severity attribute is missing.
    'none': 'Info', 'low': 'Low', 'medium': 'Medium', 'high': 'High', 'critical': 'Critical',
})

_CWE_XREF = re.compile(r'^CWE:(\d+)$', re.IGNORECASE)


class TenableNessusParser(SinglePassParser):
    def _read(self, file_obj, filename, *, log):
        tally = _SEVERITY.tally()
        findings = []
        host = None
        host_props = {}
        hosts, unfinished = 0, []
        root_seen = False
        try:
            for event, elem, parent in iter_xml(file_obj):
                tag = local_name(elem.tag)
                if parent is None:
                    if event == 'start':
                        root_seen = True
                        if tag != 'NessusClientData_v2':
                            raise ParseError(_wrong_root(tag))
                    continue
                if event == 'start':
                    if tag == 'ReportHost':
                        host = (elem.get('name') or '').strip()
                        host_props = {}
                    continue
                if tag == 'HostProperties':
                    host_props = {t.get('name'): (t.text or '').strip() for t in elem if local_name(t.tag) == 'tag'}
                    release(elem, parent)
                elif tag == 'ReportItem' and local_name(parent.tag) == 'ReportHost':
                    findings.append(_finding(elem, host, host_props, tally))
                    release(elem, parent)
                elif tag == 'ReportHost':
                    hosts += 1
                    if not host_props.get('HOST_END'):
                        unfinished.append(host)
                    release(elem, parent)
                elif tag == 'Policy':
                    release(elem, parent)
        except ParseError as exc:
            if not root_seen:
                # Not XML at all; most often the CSV export uploaded under this scan type.
                raise ParseError(f'{exc}. A Tenable Scan upload is the .nessus XML export; '
                                 f'the CSV export is not read') from exc
            raise

        notes, complete = [], True
        if hosts == 0:
            complete = None
            notes.append('the report lists no scanned host')
        elif unfinished:
            complete = False
            notes.append(f"{len(unfinished)} host(s) have no HOST_END, so the scan did not finish on them: "
                         f"{', '.join(sorted(unfinished)[:20])}")
        findings = disambiguate(findings, lambda f: short_hash((f.dast_evidence or {}).get('evidence', '')))
        mask_dast_findings(findings)  # DAST-11: after the identity (it hashes the raw evidence)
        if log:
            tally.flush(filename)
        return ReportRead(findings=findings, format_valid=True, scan_complete=complete, diagnostics=notes,
                          coverage={'hosts': hosts, 'items': len(findings)})


def _wrong_root(tag):
    if tag == 'NessusClientData':
        return 'this is a NessusClientData (v1) export; export the scan as .nessus (NessusClientData_v2)'
    return f'XML root is <{tag}>, expected <NessusClientData_v2> — export the scan from Nessus as .nessus'


def _finding(item, host, props, tally):
    plugin_id = (item.get('pluginID') or '').strip()
    if not plugin_id:
        raise ParseError('a <ReportItem> has no pluginID — not a Nessus export')
    if not host:
        raise ParseError('a <ReportHost> has no name — not a Nessus export')
    host_id = host.lower()
    port = (item.get('port') or '0').strip() or '0'
    protocol = (item.get('protocol') or 'tcp').strip().lower() or 'tcp'
    location = host_id if port == '0' else f'{host_id}:{port}/{protocol}'

    severity_word = item.get('severity')
    if severity_word in (None, ''):
        severity_word = _text(item, 'risk_factor')
    title = (item.get('pluginName') or _text(item, 'plugin_name') or f'Nessus plugin {plugin_id}').strip()

    cves = [(c.text or '').strip().upper() for c in item.findall('cve')]
    cves = [c for c in cves if CVE_ID.match(c)]
    cwe = ''
    if not cves:
        cwe_text = _text(item, 'cwe')
        if cwe_text.isdigit():
            cwe = cwe_text
        else:
            for xref in item.findall('xref'):
                match = _CWE_XREF.match((xref.text or '').strip())
                if match:
                    cwe = match.group(1)
                    break
    try:
        cvss3 = float(_text(item, 'cvss3_base_score')) if _text(item, 'cvss3_base_score') else None
    except ValueError:
        cvss3 = None

    facts = [f'**Host:** {host}']
    if props.get('host-ip') and props['host-ip'] != host:
        facts.append(f"**IP:** {props['host-ip']}")
    if props.get('host-fqdn') and props['host-fqdn'] != host:
        facts.append(f"**FQDN:** {props['host-fqdn']}")
    service = (item.get('svc_name') or '').strip()
    facts.append(f'**Port:** {port}/{protocol}' + (f' ({service})' if service else ''))
    facts.append(f'**Plugin:** {plugin_id}' + (f" ({item.get('pluginFamily')})" if item.get('pluginFamily') else ''))
    if cves:
        facts.append(f"**CVEs:** {', '.join(cves)}")
    parts = [_text(item, 'synopsis'), _text(item, 'description'), '\n'.join(facts)]
    output = _text(item, 'plugin_output')
    if output:
        parts.append(f'**Plugin output:**\n```\n{bounded(output, 4000)}\n```')

    solution = _text(item, 'solution')
    refs = []
    for see_also in item.findall('see_also'):
        for url in (see_also.text or '').split():
            if url.startswith(('http://', 'https://')) and url not in refs:
                refs.append(url)

    return ParsedFinding(
        title=title,
        severity=tally.read(severity_word),
        description='\n\n'.join(p for p in parts if p),
        mitigation='' if solution.lower() == 'n/a' else solution,
        refs='\n'.join(refs),
        file_path=location,
        cve=cves[0] if cves else '',
        cwe=cwe,
        cvssv3_score=cvss3,
        unique_id_from_tool=f'{plugin_id}|{host_id}|{port}/{protocol}',
        dast_evidence=_dast_evidence(uri=location, evidence=output),
        tags=['nessus', 'dast'],
    )
