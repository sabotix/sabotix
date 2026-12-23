"""ZAP XML report (`zap-baseline.py -x`, "Generate Report" → XML). DefectDojo scan_type "ZAP Scan".

`<OWASPZAPReport version generated>` with one `<site name host port ssl>` per scanned host, each with
`<alerts><alertitem>`: `pluginid`, `alertRef`, `alert` (the name), `riskcode`/`riskdesc` ("Risk (Confidence)"),
`confidence`, `desc`, `solution`, `reference`, `cweid`, `otherinfo`, and `<instances><instance>` with `uri`,
`method`, `param`, `attack`, `evidence`.

Read through `xml_stream.iter_xml` in one pass (DAST-08): malformed XML is our `ParseError`, each alert is dropped
once read, and `describe_report`/`parse_report` share the read (`SinglePassParser`).

Identity (DAST-08, 2026-10-25; it was `alert name | URI with query | METHOD | param`):

    <alert key> | <location> | METHOD | param

- the alert key is ZAP's `alertRef` when it is the `pluginid` or a variant of it (`10020-1`), else the `pluginid`,
  else (a report without plugin ids) the alert name. ZAP renames alerts; the plugin id stays. One plugin can raise
  several distinct alerts (10020-1 "Missing Anti-clickjacking Header", 10020-2 "Multiple X-Frame-Options Header
  Entries"), which `alertRef` keeps apart and the bare plugin id would merge;
- the location is the URI without query and fragment (`zap_location`): scheme and host lower-cased, the scheme's
  default port and any user info dropped, the path kept as written (a trailing slash on a non-root path dropped,
  as before). A query that changes between runs (`?sid=`, `?_=<timestamp>`) no longer makes a new finding;
- `file_path` and `dast_evidence.uri` keep the full URI as reported, with the query values of secret-named parameters
  masked (DAST-11, `dast_evidence_mask`): they are evidence, not identity.

Site-wide alerts (DAST-19): the plugins in `ZAP_SITE_WIDE_PLUGINS` report a response-header policy, which ZAP
raises once per response. They become ONE finding per alert key, host and parameter, at the host root
(`https://host/`), with the affected URLs listed in the description and in `dast_evidence.urls` (bounded, with
`url_count`). DAST routing sends it where the host's `/` rule points. Every other alert stays one per request.

Tool-meta alerts (`ZAP_META_PLUGINS`, "ZAP is Out of Date") say nothing about the target; they are not findings,
and the import's diagnostics say how many were left out.

Confidence: ZAP's own word (`confidence` 0-4, else the bracket of `riskdesc`) in `dast_evidence.confidence`.
References: the URLs in `<reference>` (ZAP writes them as `<p>` HTML), one per line, as the other parsers store them.
"""
import html
import json
import re
from collections import Counter
from urllib.parse import urlsplit

from . import ParseError, scan_meta
from .base import ParsedFinding
from .fields import xml_child_text as _text
from .dast_evidence_mask import mask_dast_findings
from .dast_exchange import exchange_text
from .report_reading import ReportRead, SinglePassParser
from .severity_words import SeverityWords
from .xml_stream import iter_xml, local_name, release

#: ZAP's risk: `riskcode` 0-3, or the first word of `riskdesc`, which reads
#: "Risk (Confidence)". The confidence in brackets is not the severity: reading
#: any severity word in riskdesc rated "Low (Medium)" as Medium (PARSE-04).
_RISK = SeverityWords('ZAPParser', {
    '0': 'Info', '1': 'Low', '2': 'Medium', '3': 'High',
    'informational': 'Info', 'info': 'Info', 'low': 'Low', 'medium': 'Medium', 'high': 'High',
})

#: DAST-08: alerts about ZAP itself, not about the scanned target, by plugin id. They are never findings; the import
#: diagnostics count them. Taken from ZAP's alert index (zaproxy.org/docs/alerts, 2026-10-25), where 10116 is the
#: only alert that describes the tool rather than the target; the owner's first baseline (test 11241) carried it as
#: finding 255022. Add an id here only for an alert that says nothing about the site.
ZAP_META_PLUGINS = {
    '10116': 'ZAP is Out of Date',
}

#: DAST-19: passive alerts about a response-header policy, which ZAP raises once per response although the policy
#: is set (and fixed) for the whole host. One finding per alert key, host and parameter, at the host root. Plugin
#: ids from ZAP's alert index (2026-10-25); every variant of a plugin (`10035-1` .. `10035-8`) is site-wide with it.
#: Per-request alerts (injections, disclosures in a page, cookies, missing anti-CSRF tokens on a form) are not here.
ZAP_SITE_WIDE_PLUGINS = {
    '10015': 'Re-examine Cache-control Directives',
    '10020': 'Anti-clickjacking Header (X-Frame-Options)',
    '10021': 'X-Content-Type-Options Header Missing',
    '10035': 'Strict-Transport-Security Header',
    '10036': 'Server Leaks Version Information via "Server" HTTP Response Header Field',
    '10037': 'Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s)',
    '10038': 'Content Security Policy (CSP) Header Not Set',
    '10039': 'X-Backend-Server Header Information Leak',
    '10049': 'Content Cacheability (Non-Storable / Storable Content)',
    '10052': 'X-ChromeLogger-Data (XCOLD) Header Information Leak',
    '10055': 'CSP (policy directive problems)',
    '10061': 'X-AspNet-Version Response Header',
    '10063': 'Permissions Policy Header Not Set',
    '10109': 'Modern Web Application',
    '10112': 'Session Management Response Identified',
    '90004': 'Insufficient Site Isolation Against Spectre Vulnerability',
}

#: How many affected URLs a site-wide finding keeps in `dast_evidence.urls`, and how many its description lists.
SITE_WIDE_URLS_KEPT = 50
SITE_WIDE_URLS_LISTED = 10

#: ZAP's confidence codes. 0 is ZAP's own "False Positive" mark, 4 "User Confirmed".
_CONFIDENCE = {'0': 'False Positive', '1': 'Low', '2': 'Medium', '3': 'High', '4': 'Confirmed'}

_URL = re.compile(r'''https?://[^\s<>"']+''')
_TAG = re.compile(r'<[^>]+>')
_PLUGIN_ID = re.compile(r'^\d{1,10}$')
_DEFAULT_PORTS = {'http': 80, 'https': 443}


def _risk_word(alert) -> str:
    code = (alert.findtext('riskcode') or '').strip()
    if code:
        return code
    return (alert.findtext('riskdesc') or '').split('(', 1)[0].strip()


_EVIDENCE_LIMITS = {
    'uri': 2048,
    'method': 16,
    'param': 256,
    'attack': 2000,
    'evidence': 4000,
    'otherinfo': 4000,
    'confidence': 32,
}


def _bounded(value, field):
    """Normalize one ZAP text field without retaining unbounded scanner data."""
    text = (value or '').strip()
    return text[:_EVIDENCE_LIMITS[field]]


def _dast_evidence(uri='', method='', param='', attack='', evidence='', otherinfo='', confidence='', request='',
                   response=''):
    """The structured DAST evidence every DAST parser writes (FDI-05): bounded, empty values left out.

    Not masked here: a parser builds its identity from the raw text (Nessus and OpenVAS hash the evidence), so each DAST
    parser calls `mask_dast_findings` on its findings once the identity is final (DAST-11).

    `request` and `response` (DAST-10, Burp, Nuclei and GitLab DAST) are text already through
    `dast_exchange.exchange_text`; masking and the 8 000-character cut come with the mask, in that order."""
    values = {
        'uri': _bounded(uri, 'uri'),
        'method': _bounded(method, 'method').upper(),
        'param': _bounded(param, 'param'),
        'attack': _bounded(attack, 'attack'),
        'evidence': _bounded(evidence, 'evidence'),
        'otherinfo': _bounded(otherinfo, 'otherinfo'),
        'confidence': _bounded(confidence, 'confidence'),
        'request': exchange_text(request),
        'response': exchange_text(response),
    }
    return {key: value for key, value in values.items() if value}


def normalize_uri(uri: str) -> str:
    """A URI reduced to what identifies the location, and nothing more.

    Scheme and host casing are case-insensitive per RFC 3986; the path and query
    are NOT — `/Admin` and `/admin` can be different resources — so only the
    authority is lowercased. A trailing slash on a non-empty path is dropped
    because ZAP reports the same resource both ways across runs, which would
    otherwise make every rescan look like a new finding.

    Shared by the dedup hash (`file_path`), GitLab DAST and `report_reading.url_location`; ZAP's own identity uses
    `zap_location` since DAST-08.
    """
    from urllib.parse import urlunsplit

    raw = (uri or '').strip()
    if not raw:
        return ''
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if not parts.scheme and not parts.netloc:
        path = raw.rstrip('/') or raw
        return path
    path = parts.path
    if len(path) > 1:
        path = path.rstrip('/') or '/'
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path,
                       parts.query, ''))


def _origin_parts(raw):
    """(scheme, authority, path) of an absolute URL, normalised; None for anything that is not one."""
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc or not host:
        return None
    scheme = parts.scheme.lower()
    authority = f'[{host}]' if ':' in host else host
    if port is not None and _DEFAULT_PORTS.get(scheme) != port:
        authority += f':{port}'
    return scheme, authority, parts.path


def zap_location(uri: str) -> str:
    """Where a ZAP alert was raised, as identity (DAST-08): the URI without query, fragment and user info; scheme and
    host lower-cased, the scheme's default port dropped; the path as written, a trailing slash on a non-root path
    dropped (ZAP reports a resource both ways). A value that is not an absolute URL loses its query and fragment."""
    raw = (uri or '').strip()
    if not raw:
        return ''
    parsed = _origin_parts(raw)
    if parsed is None:
        bare = raw.split('#', 1)[0].split('?', 1)[0]
        return bare.rstrip('/') or bare or raw
    scheme, authority, path = parsed
    path = path or '/'
    if len(path) > 1:
        path = path.rstrip('/') or '/'
    return f'{scheme}://{authority}{path}'


def site_root(uri: str) -> str:
    """The host root a site-wide alert is filed at (DAST-19): `scheme://host[:port]/`; a value that is not an
    absolute URL is its own `zap_location`."""
    parsed = _origin_parts((uri or '').strip())
    if parsed is None:
        return zap_location(uri)
    scheme, authority, _path = parsed
    return f'{scheme}://{authority}/'


def zap_instance_identity(rule: str, uri: str, method: str, param: str) -> str:
    """The stable identity of one ZAP alert instance (DAST-08).

    alert key (`alert_key`) + location without query (`zap_location`) + method + parameter. The method keeps a
    rule firing on GET and POST of one URI apart.
    """
    return "|".join([
        (rule or '').strip(),
        zap_location(uri),
        (method or '').strip().upper(),
        (param or '').strip(),
    ])


def plugin_id(alert) -> str:
    """The alert's `pluginid` when it is one (digits), else ''."""
    value = _text(alert, 'pluginid')
    return value if _PLUGIN_ID.match(value) else ''


def alert_key(alert, title: str) -> str:
    """The rule part of the identity: `alertRef` when it is the plugin id or a variant of it, else the plugin id,
    else the alert name."""
    pid = plugin_id(alert)
    if not pid:
        return (title or '').strip()
    ref = _text(alert, 'alertRef')
    if ref == pid or (ref.startswith(pid + '-') and ref[len(pid) + 1:].isdecimal() and len(ref) <= 24):
        return ref
    return pid


def confidence_of(alert) -> str:
    """ZAP's confidence word: the `confidence` code, else the bracket of `riskdesc` ("Low (Medium)")."""
    code = _text(alert, 'confidence')
    if code in _CONFIDENCE:
        return _CONFIDENCE[code]
    desc = alert.findtext('riskdesc') or ''
    if '(' in desc:
        return desc.split('(', 1)[1].split(')', 1)[0].strip()[:_EVIDENCE_LIMITS['confidence']]
    return ''


def reference_urls(text: str) -> str:
    """ZAP's `<reference>` (HTML paragraphs, one URL each) as one URL per line, in order, without repeats. Text with
    no URL at all is kept without its tags."""
    urls = []
    for match in _URL.findall(text or ''):
        url = html.unescape(match).rstrip('.,;:)]}')
        if url and url not in urls:
            urls.append(url)
    if urls:
        return '\n'.join(urls)
    return html.unescape(_TAG.sub(' ', text or '')).strip()[:2000]


_SEVERITY_RANK = {'Info': 0, 'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
#: How many distinct evidence values a collapsed finding lists.
_EVIDENCE_LISTED = 10


def _representative_key(finding):
    """A total order on same-identity instances, independent of report order."""
    return (_SEVERITY_RANK.get(finding.severity, -1), finding.title or '', finding.description or '',
            json.dumps(finding.dast_evidence or {}, sort_keys=True))


def _inline(value: str) -> str:
    """An evidence value as Markdown inline code: bounded, without backticks."""
    return value[:200].replace('`', "'")


def collapse_same_identity(findings):
    """One finding per identity (PARSE-04, organizer decision 2026-09-29).

    ZAP lists every instance of an alert, and some alerts repeat on one request:
    "Timestamp Disclosure" once per timestamp in the page. Those instances share
    an identity (rule + URI + method + parameter), so the import always folded
    them into one row; the parse now says so itself. The most severe instance is
    kept (ties broken on content, so report order does not matter), and the
    description lists how many instances there were and their distinct evidence.
    A finding alone under its identity is returned unchanged.
    """
    groups = {}
    for finding in findings:
        groups.setdefault(finding.unique_id_from_tool, []).append(finding)
    collapsed, done = [], set()
    for finding in findings:
        uid = finding.unique_id_from_tool
        if uid in done:
            continue
        done.add(uid)
        group = groups[uid]
        if len(group) == 1:
            collapsed.append(finding)
            continue
        chosen = max(group, key=_representative_key)
        values = sorted({(f.dast_evidence or {}).get('evidence', '') for f in group} - {''})
        lines = [f"\n\n**{len(group)} instances** of this alert on this request."]
        if values:
            lines.append('Evidence:')
            lines += [f"- `{_inline(value)}`" for value in values[:_EVIDENCE_LISTED]]
            if len(values) > _EVIDENCE_LISTED:
                lines.append(f"- ... and {len(values) - _EVIDENCE_LISTED} more")
        chosen.description = (chosen.description or '') + '\n'.join(lines)
        collapsed.append(chosen)
    return collapsed


def _zap_scan_meta(root_attrs, site_names):
    """RPT-01 part 1: the root's `version` (ZAP's own) and `generated` (when the report was written; ZAP writes it
    in the server's local time, with no zone, read here as UTC), plus the names of the sites (targets) it covered."""
    generated = root_attrs.get('generated')
    parsed = None
    if generated:
        from email.utils import parsedate_to_datetime
        try:
            parsed = parsedate_to_datetime(generated)
        except (TypeError, ValueError):
            parsed = None
    return scan_meta.build(
        tool_version=scan_meta.text_of(root_attrs.get('version'), 50),
        report_generated_at=scan_meta.iso_utc(parsed if parsed is not None else generated),
        targets=[name for name in (scan_meta.text_of(site) for site in site_names[:20]) if name],
    )


class _SiteWide:
    """The instances of one site-wide alert on one host (DAST-19), gathered across the report."""

    def __init__(self, rule, root, param):
        self.rule, self.root, self.param = rule, root, param
        self.candidates = []        # one ParsedFinding per instance, the representative is chosen from them
        self.urls = set()

    def add(self, finding, uri):
        self.candidates.append(finding)
        location = zap_location(uri)
        if location:
            self.urls.add(location)

    def finding(self):
        chosen = max(self.candidates, key=_representative_key)
        urls = sorted(self.urls)
        lines = [f"\n\n**Site-wide:** ZAP raised this alert on {len(urls)} "
                 f"URL{'s' if len(urls) != 1 else ''} of {self.root}; it is filed once for the host."]
        lines += [f"- `{_inline(url)}`" for url in urls[:SITE_WIDE_URLS_LISTED]]
        if len(urls) > SITE_WIDE_URLS_LISTED:
            lines.append(f"- ... and {len(urls) - SITE_WIDE_URLS_LISTED} more")
        evidence = dict(chosen.dast_evidence or {})
        evidence.pop('method', None)
        evidence['uri'] = _bounded(self.root, 'uri')
        evidence['urls'] = [_bounded(url, 'uri') for url in urls[:SITE_WIDE_URLS_KEPT]]
        evidence['url_count'] = len(urls)
        return ParsedFinding(
            title=chosen.title,
            severity=chosen.severity,
            description=(chosen.description or '') + '\n'.join(lines),
            mitigation=chosen.mitigation,
            refs=chosen.refs,
            file_path=self.root,
            cwe=chosen.cwe,
            unique_id_from_tool=zap_instance_identity(self.rule, self.root, '', self.param),
            endpoint_method='',
            endpoint_param=self.param,
            dast_evidence=evidence,
            tags=["zap", "dast"],
        )


def _site_wide(alert) -> bool:
    return plugin_id(alert) in ZAP_SITE_WIDE_PLUGINS


class ZAPParser(SinglePassParser):
    def _read(self, file_obj, filename, *, log):
        """One streamed read. A site with no <alertitem> is a clean result; NO site element at all means the scan
        never reached a target, which is not the same thing."""
        tally = _RISK.tally()
        root_tag, root_attrs = None, {}
        site_stack, site_names = [], []
        sites = alerts = 0
        findings, groups, meta = [], {}, Counter()
        for event, elem, parent in iter_xml(file_obj):
            if parent is None:
                if event == 'start':
                    root_tag, root_attrs = local_name(elem.tag), dict(elem.attrib)
                continue
            name = local_name(elem.tag)
            if name == 'site':
                if event == 'start':
                    sites += 1
                    site_name = (elem.get('name') or '').strip()
                    site_stack.append(elem.get('name', ''))
                    if site_name and len(site_names) < 20:
                        site_names.append(site_name)
                else:
                    site_stack.pop()
                    release(elem, parent)
                continue
            if event == 'end' and name == 'alertitem' and site_stack:
                alerts += 1
                self._alert(elem, site_stack[-1], tally, findings, groups, meta)
                release(elem, parent)

        if root_tag != 'OWASPZAPReport' and not sites:
            raise ParseError(f'XML root is <{root_tag}> with no <site> — not a ZAP report')
        if not sites:
            return ReportRead(findings=[], format_valid=True, scan_complete=False,
                              diagnostics=['ZAP report contains no <site>: nothing was scanned'],
                              coverage={'sites': 0})

        findings = collapse_same_identity(findings + [group.finding() for group in groups.values()])
        mask_dast_findings(findings)  # DAST-11: after the identity is final, before anything is stored
        diagnostics, coverage = [], {'sites': sites, 'alerts': alerts}
        if meta:
            count = sum(meta.values())
            named = ', '.join(f'{pid} {title}' for (pid, title) in sorted(meta))
            diagnostics.append(f'{count} ZAP alert{"s" if count != 1 else ""} about ZAP itself '
                               f'{"were" if count != 1 else "was"} not imported as findings ({named})')
            coverage['tool_meta_alerts'] = count
        if groups:
            coverage['site_wide_findings'] = len(groups)
        if log:
            tally.flush(filename)
        return ReportRead(findings=findings, format_valid=True, scan_complete=True, diagnostics=diagnostics,
                          coverage=scan_meta.add_to(coverage, scan_meta.safe(_zap_scan_meta, root_attrs, site_names)))

    @staticmethod
    def _alert(alert, site_name, tally, findings, groups, meta):
        title = alert.findtext("alert", "ZAP Alert")
        pid = plugin_id(alert)
        if pid in ZAP_META_PLUGINS:
            meta[(pid, ZAP_META_PLUGINS[pid])] += 1
            return
        rule = alert_key(alert, title)
        severity = tally.read(_risk_word(alert))
        description = alert.findtext("desc", "")
        mitigation = alert.findtext("solution", "")
        refs = reference_urls(alert.findtext("reference", ""))
        confidence = confidence_of(alert)
        # ZAP writes -1 (and some versions 0) for "no CWE"; only a
        # positive number is a CWE (PARSE-04).
        cwe = (alert.findtext("cweid", "") or "").strip()
        if not (cwe.isdecimal() and len(cwe) <= 6 and int(cwe) > 0):
            cwe = ""
        otherinfo = alert.findtext("otherinfo", "")
        site_wide = _site_wide(alert)

        instances = alert.findall(".//instance")
        rows = [(inst.findtext("uri", site_name), inst.findtext("method", ""), inst.findtext("param", ""),
                 inst.findtext("attack", ""), inst.findtext("evidence", "")) for inst in instances]
        if not rows:
            rows = [(site_name, None, None, "", "")]
        for uri, method, param, attack, evidence in rows:
            full_desc = description
            # A site-wide finding lists its URLs instead of one request's context.
            if (method or param) and not site_wide:
                full_desc += f"\n\n**Context:**\nURI: {uri}\nMethod: {method}\nParameter: {param}"
            finding = ParsedFinding(
                title=title,
                severity=severity,
                description=full_desc,
                mitigation=mitigation,
                refs=refs,
                file_path=uri,
                cwe=cwe,
                # The method belongs in the identity: the same rule on the same URI via GET and via POST are two
                # different findings, and leaving the method out collapsed them onto one row.
                unique_id_from_tool=zap_instance_identity(rule, uri, method or "", param or ""),
                endpoint_method=method or "",
                endpoint_param=param or "",
                dast_evidence=_dast_evidence(uri, method or "", param or "", attack, evidence, otherinfo,
                                             confidence),
                tags=["zap", "dast"],
            )
            if site_wide:
                root = site_root(uri)
                key = (rule, root, (param or "").strip())
                group = groups.get(key)
                if group is None:
                    group = groups[key] = _SiteWide(rule, root, (param or "").strip())
                group.add(finding, uri)
            else:
                findings.append(finding)
