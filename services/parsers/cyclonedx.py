import logging
from services.parsers import ParseError, scan_meta
from services.parsers.base import (BaseScanParser, ParsedFinding, parse_purl, _PURL_TYPE_TO_ECOSYSTEM,
                                   is_os_purl, list_value, load_json_report_counted, note_unreadable, objects_in,
                                   undecodable_diagnostic, without_wrong_types)
from services.parsers.cyclonedx_xml import (COMPONENT, COMPONENTS_COMPLETE, METADATA, VULNERABILITIES_LISTED,
                                            VULNERABILITY, looks_like_xml, read_bom)
from services.parsers.fields import CVE_ID
from services.parsers.severity_words import SeverityWords
from services.advisory_ecosystems import os_ecosystem
from services.os_identity import os_from_purl
from services.runtime_components import (is_jvm_purl, jdk_entry_from_jvm, os_entry, os_package_version_from_purl)

logger = logging.getLogger(__name__)

#: CycloneDX's rating severities (spec 1.4+). A vulnerability with no rating, or
#: a first rating with no severity, is Info, uncounted: the spec makes it optional.
_SEVERITY = SeverityWords('CycloneDXParser', {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'info': 'Info',
    'none': 'Info', 'unknown': 'Info',
})


def _cve_of(vuln_id, references):
    """The CVE a CycloneDX vulnerability names: its own id when that is a CVE,
    else the first CVE among its `references` (OSS Index names vulnerabilities
    by UUID; GitHub by GHSA). Empty when neither is."""
    if CVE_ID.match(vuln_id):
        return vuln_id
    for ref in references if isinstance(references, list) else []:
        ref_id = str(ref.get('id') or '') if isinstance(ref, dict) else ''
        if CVE_ID.match(ref_id):
            return ref_id
    return ''


def _component(comp_data):
    """(name, version, ecosystem, purl namespace) of a BOM component, or empty values."""
    if not isinstance(comp_data, dict):
        return '', '', '', ''
    comp_name = comp_data.get('name', '')
    comp_version = comp_data.get('version', '')
    ecosystem = purl_namespace = ''
    # Ecosystem resolution: prefer CycloneDX 'group' field (more reliable
    # than PURL for maven namespace), fall back to PURL parsing
    comp_purl = comp_data.get('purl', '')
    parsed = parse_purl(comp_purl) if comp_purl else None
    if parsed:
        ecosystem = _PURL_TYPE_TO_ECOSYSTEM.get(parsed['type'], '')
        # CycloneDX 'group' field is preferred over PURL namespace for maven
        purl_namespace = comp_data.get('group') or parsed['namespace']
    elif comp_data.get('group'):
        # No PURL but has group — likely maven
        purl_namespace = comp_data['group']
    return comp_name, comp_version, ecosystem, purl_namespace


#: What the parser says a finding is about, in its tags (the classifier, the dependency filter and No-Fix Auto-RA read
#: them): a package an operating system installed, or a library.
_OS_PACKAGE_TAG = 'os-package'
_LIBRARY_TAG = 'sca'


def _is_os_package(comp_data, ref):
    """Is the package a finding is about one an OS package manager installed? Its PURL says so (`base.OS_PURL_TYPES`).

    The PURL is the component's own, else the vulnerability's `ref`: producers commonly write the PURL as the `bom-ref`
    (the components of DefectDojo's Ubuntu sample do), and a vulnerability may name a package the `components` list does
    not hold (that sample has one, `pkg:deb/debian/tar@...`), which would otherwise be read as a library. A `ref` that
    is not a PURL (a name, a UUID) says nothing, and neither does a component with no PURL: both stay libraries, as
    every CycloneDX finding was.
    """
    purl = comp_data.get('purl') if isinstance(comp_data, dict) else None
    return is_os_purl(purl or ref)


def _package_os(comp_data, ref):
    """(family, release) of an OS package (ADV-23) from the PURL `_is_os_package` read: its `distro=` qualifier
    (`pkg:deb/debian/libc6@2.36-9?distro=debian-12`), else its namespace (`pkg:deb/ubuntu/...`) with no release."""
    purl = comp_data.get('purl') if isinstance(comp_data, dict) else None
    return os_from_purl(purl or ref)


def _affected_refs(vuln, where):
    """The `ref` of each entry of `affects`. `affects` may be absent (one finding with no component); one
    that is not an array, an entry that is not an object and a ref that is not text are noted: each used to
    read as fewer affected components, or raised."""
    if 'affects' not in vuln:
        return []
    refs = []
    for index, entry in objects_in(list_value(vuln['affects'], f'{where}.affects', null_is_empty=False),
                                   f'{where}.affects'):
        ref = entry.get('ref')
        if ref is not None and not isinstance(ref, str):
            note_unreadable(f'{where}.affects[{index}].ref', ref, 'text')
            ref = None
        refs.append(ref)
    return refs


def _index_component(components, comp, index):
    """Add a BOM component to the `components` lookup, keyed by its `bom-ref` and else its `name`. PARSE-09 part 1:
    a value of a type CycloneDX never has there is noted and read as absent (base.note_unreadable), which makes the
    report not complete; an object or array here used to raise TypeError, a 500 for the import."""
    if isinstance(comp, dict):
        comp = without_wrong_types(comp, f'components[{index}]',
                                   text=('bom-ref', 'name', 'version', 'purl', 'group'))
        bom_ref = comp.get('bom-ref') or comp.get('name')
        if bom_ref:
            components[bom_ref] = comp


def _findings_of(vuln, vuln_index, components, tally):
    """The findings of one vulnerability (a dictionary, as JSON loads it and as `cyclonedx_xml` builds it from the
    XML), one per affected component. The one mapping both formats share: a BOM and its twin in the other format
    give the same findings because they go through here (PARSE-11)."""
    where = f'vulnerabilities[{vuln_index}]'
    vuln = without_wrong_types(vuln, where, text=('id', 'description', 'detail', 'recommendation'))

    vuln_id = str(vuln.get('id') or "")
    cve_id = _cve_of(vuln_id, vuln.get('references'))
    description = vuln.get('description') or vuln.get('detail') or f"Vulnerability {vuln_id}"

    # Severity: the first rating's word. A rating that is not an object
    # used to raise here and fail the import (PARSE-05).
    ratings = vuln.get('ratings')
    first = ratings[0] if isinstance(ratings, list) and ratings else None
    word = first.get('severity') if isinstance(first, dict) else None
    severity = tally.read(word) if word is not None and str(word).strip() else "Info"

    # Recommendation / mitigation
    mitigation = vuln.get('recommendation') or ""

    # One finding per affected component: only the first used to be
    # read, so a vulnerability in several packages lost all but one
    # (PARSE-04). A vulnerability naming none stays one finding.
    findings = []
    for ref in _affected_refs(vuln, where) or [None]:
        component = components.get(ref) if ref else None
        comp_name, comp_version, ecosystem, purl_namespace = _component(component)
        title = (f"{vuln_id} in {comp_name}" if vuln_id and comp_name
                 else (vuln_id or f"Vulnerability in {comp_name or 'component'}"))
        is_os = _is_os_package(component, ref)
        os_family, os_release = _package_os(component, ref) if is_os else (None, None)
        findings.append(ParsedFinding(
            title=title,
            severity=severity,
            description=description,
            mitigation=mitigation,
            component_name=comp_name,
            component_version=comp_version,
            # Only a CVE id (PARSE-04, D11); the advisory's own id is the identity.
            cve=cve_id,
            # Import matches on this before the hash, so it names the
            # component too: one vulnerability on three components is
            # three findings, not one (PARSE-04).
            unique_id_from_tool=f"{vuln_id}|{comp_name}@{comp_version}" if comp_name else vuln_id,
            tags=["cyclonedx", _OS_PACKAGE_TAG if is_os else _LIBRARY_TAG],
            ecosystem=ecosystem,
            purl_namespace=purl_namespace,
            os_family=os_family or '',
            os_release=os_release or '',
        ))
    return findings


def _property(comp, name):
    """The value of a component's `properties` entry called `name`, or ''. Read without notes (inventory only)."""
    properties = comp.get('properties')
    for entry in properties if isinstance(properties, list) else ():
        if isinstance(entry, dict) and entry.get('name') == name and isinstance(entry.get('value'), str):
            return entry['value']
    return ''


def _list_component(parser, comp):
    """MAL-01: one top-level BOM component in the parser's component inventory, when its Package URL names a language
    ecosystem. INV-06: an OS package (`pkg:rpm|deb|apk`) is listed under its distribution's key (`os_ecosystem`) with
    the component's own `version` (the text its finding carries; Syft writes `[epoch:]version[-release]` there), a
    `type: operating-system` component as the `os` row, and Syft's JVM component (`pkg:generic/.../jdk|jre|openjdk|
    zulu`) as a `jdk` row. Never raises."""
    if parser is None or not isinstance(comp, dict):
        return
    try:
        name, version, ecosystem, purl_namespace = _component(comp)
        purl = comp.get('purl') if isinstance(comp.get('purl'), str) else ''
        if comp.get('type') == 'operating-system':
            entry = os_entry(name, version)
            if entry:
                parser.note_listed_component(*entry)
            return
        if is_os_purl(purl):
            os_family, os_release = os_from_purl(purl)
            os_key = os_ecosystem(os_family, os_release)
            parsed = parse_purl(purl)
            if os_key and parsed:
                parser.note_listed_component(os_key, '', name or parsed['name'], version or os_package_version_from_purl(purl))
            return
        if is_jvm_purl(purl):
            entry = jdk_entry_from_jvm(purl, _property(comp, 'syft:location:0:path'))
            if entry:
                parser.note_listed_component(*entry)
            return
        parsed = parse_purl(purl) if purl else None
        if parsed:
            # The PURL's own namespace and name: CycloneDX's `group` is Maven's groupId, never npm's scope.
            namespace = parsed['namespace'] if ecosystem != 'maven' else (purl_namespace or parsed['namespace'])
            parser.note_listed_component(ecosystem, namespace, parsed['name'] or name, parsed['version'] or version)
    except Exception:
        return


def _findings_from_bom(components, vulnerabilities, tally, parser=None):
    """The findings of a BOM's `components` and `vulnerabilities` lists as JSON loads them, in the order of the
    report. Components are looked up by `bom-ref` and `name`, top level only, later entries overriding earlier ones.
    MAL-01: with `parser`, each top-level component also goes into its component inventory."""
    by_ref = {}
    for index, comp in enumerate(components):
        _index_component(by_ref, comp, index)
        _list_component(parser, comp)
    findings = []
    for vuln_index, vuln in enumerate(vulnerabilities):
        if isinstance(vuln, dict):
            findings.extend(_findings_of(vuln, vuln_index, by_ref, tally))
    return findings


def _cyclonedx_scan_meta(data):
    """RPT-01 part 1 (JSON BOMs): `metadata.timestamp`, the first tool in `metadata.tools` (the 1.4 list or the
    1.5 `{components: [...]}` form) and `specVersion`. Evidence only."""
    metadata = data.get('metadata') if isinstance(data.get('metadata'), dict) else {}
    tools = metadata.get('tools')
    if isinstance(tools, dict):
        tools = tools.get('components') or tools.get('services')
    tool = next((t for t in tools if isinstance(t, dict)), {}) if isinstance(tools, list) else {}
    return _bom_scan_meta(data.get('specVersion'), metadata.get('timestamp'),
                          tool.get('name') or tool.get('group'), tool.get('version'))


def _bom_scan_meta(spec_version, timestamp, tool_name, tool_version):
    """The one shape both readers (JSON and XML) hand over, so a BOM and its twin give the same document. A BOM that
    says nothing about its making (the spec version alone) records nothing: that is the format, not the run."""
    meta = scan_meta.build(
        tool_version=scan_meta.text_of(tool_version, 50),
        generator=scan_meta.text_of(tool_name, 100),
        report_generated_at=scan_meta.iso_utc(timestamp),
    )
    if meta is None:
        return None
    return {**meta, **(scan_meta.build(format_version=scan_meta.text_of(spec_version, 20)) or {})}


class CycloneDXParser(BaseScanParser):
    def _load(self, file_obj):
        """(BOM, diagnostics, replaced), read the one way `describe_report` and `parse` share, or `ParseError`.

        PARSE-09 part 0: `parse` used to decode strictly and swallow the error, while `describe_report` read
        the same bytes with `load_json_report`. One byte that is not UTF-8 inside a string then read as a
        complete BOM with no findings, and a reimport closed every open finding in the stream. Both read here
        now: such a byte is U+FFFD and counted in `replaced` (decision K3 (c)), and what this refuses,
        `describe_report` calls format-invalid and `parse` refuses too.
        """
        data, diagnostics, replaced = load_json_report_counted(file_obj)
        if data is None:
            raise ParseError('; '.join(diagnostics) or 'the report is JSON null')
        if not isinstance(data, dict):
            raise ParseError('top level is not a CycloneDX BOM object')
        # Real CycloneDX JSON always declares bomFormat. Another value is another
        # format; none at all is accepted on shape but proves nothing, because a
        # clean Snyk report (`"vulnerabilities": []`) has that shape too and used
        # to read as a complete BOM (PARSE-01 F2).
        if 'bomFormat' in data:
            if str(data.get('bomFormat')).lower() != 'cyclonedx':
                raise ParseError(f'bomFormat is {data.get("bomFormat")!r}, not CycloneDX')
        else:
            if 'components' not in data and 'vulnerabilities' not in data:
                raise ParseError('no bomFormat=CycloneDX and no components/vulnerabilities')
            diagnostics.append('bomFormat missing; accepted on components/vulnerabilities shape')
        for key in ('components', 'vulnerabilities'):
            if key in data and not isinstance(data[key], list):
                raise ParseError(f'"{key}" is not a list')
        # An entry that is not an object used to be skipped, so `[1, "x"]` read as a complete scan with no
        # findings (PARSE-09 part 0).
        for index, vuln in enumerate(data.get('vulnerabilities') or []):
            if not isinstance(vuln, dict):
                raise ParseError(f'vulnerabilities[{index}] is not an object')
        return data, diagnostics, replaced

    def describe_report(self, file_obj, filename: str):
        """A CycloneDX BOM declares bomFormat/specVersion. An SBOM with no
        `vulnerabilities` array is a normal, complete BOM — it just has nothing
        to report. XML (PARSE-11) is read by `_describe_xml`; everything else is JSON, as before."""
        if looks_like_xml(file_obj):
            return self._describe_xml(file_obj)
        try:
            data, diagnostics, replaced = self._load(file_obj)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        if replaced:
            # K3 (c): the findings are read, but bytes the decoder had to replace may have been a key or an
            # identity, so this report is no evidence of what is gone and closes nothing.
            diagnostics.append(undecodable_diagnostic(replaced))
        has_bom_format = 'bomFormat' in data

        coverage = {
            'components': len(data.get('components') or []),
            'vulnerabilities': len(data.get('vulnerabilities') or []),
        }
        scan_meta.add_to(coverage, scan_meta.safe(_cyclonedx_scan_meta, data))
        # A BOM that never carries a `vulnerabilities` array is an inventory of
        # components, not the output of a vulnerability analysis. Producing an
        # SBOM proves the build was walked; it proves nothing about whether
        # anything was scanned for vulnerabilities, so it cannot be authority
        # to close findings a previous scan found.
        if 'vulnerabilities' not in data:
            scan_meta.mark_inventory_only(coverage)
            return True, None, diagnostics + [
                'BOM has no "vulnerabilities" array: an SBOM is not evidence a '
                'vulnerability scan ran'
            ], coverage
        if not has_bom_format:
            return True, None, diagnostics + [
                'no bomFormat: not evidence this is a CycloneDX vulnerability report'], coverage
        return True, (None if replaced else True), diagnostics, coverage

    def _describe_xml(self, file_obj):
        """`describe_report` for an XML BOM (PARSE-11), by the JSON rules. The root element is the declaration
        (`bomFormat` in JSON); an empty `<vulnerabilities/>` is a scan that found nothing, and a BOM with no such
        element is an inventory, which closes nothing. Input the reader refuses (`ParseError`) is format-invalid."""
        components = vulnerabilities = 0
        listed = False
        made = {}
        try:
            for kind, _index, value in read_bom(file_obj):
                if kind == COMPONENT:
                    components += 1
                elif kind == VULNERABILITY:
                    vulnerabilities += 1
                elif kind == VULNERABILITIES_LISTED:
                    listed = True
                elif kind == METADATA:
                    made = value or {}
        except ParseError as exc:
            return False, None, [str(exc)], {}
        coverage = {'components': components, 'vulnerabilities': vulnerabilities}
        scan_meta.add_to(coverage, scan_meta.safe(
            _bom_scan_meta, made.get('spec_version'), made.get('timestamp'), made.get('tool_name'),
            made.get('tool_version')))
        if not listed:
            scan_meta.mark_inventory_only(coverage)
            return True, None, ['BOM has no <vulnerabilities> element: an SBOM is not evidence a '
                                'vulnerability scan ran'], coverage
        return True, True, [], coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        if looks_like_xml(file_obj):
            return self._parse_xml(file_obj, filename)
        try:
            data, _diagnostics, _replaced = self._load(file_obj)
        except ParseError as exc:
            raise ParseError(f'{filename}: {exc}') from exc

        tally = _SEVERITY.tally()
        self.start_component_list()
        findings = _findings_from_bom(data.get('components', []), data.get('vulnerabilities', []), tally,
                                      parser=self)
        tally.flush(filename)
        return findings

    def _parse_xml(self, file_obj, filename):
        """The findings of an XML BOM (PARSE-11): the reader hands over each component and vulnerability as the
        dictionary JSON would hold, and the mapping is `_findings_of`, the JSON path's own.

        Components come before vulnerabilities in the schema, so each vulnerability is mapped as it arrives. One
        that comes first (a BOM the schema would not write) waits until the components are in, or until the end
        when the BOM has none."""
        tally = _SEVERITY.tally()
        self.start_component_list()
        components, waiting, findings = {}, [], []
        components_in = False
        try:
            for kind, index, value in read_bom(file_obj):
                if kind == COMPONENT:
                    _index_component(components, value, index)
                    _list_component(self, value)
                elif kind == COMPONENTS_COMPLETE:
                    components_in = True
                    for waiting_index, vuln in waiting:
                        findings.extend(_findings_of(vuln, waiting_index, components, tally))
                    waiting.clear()
                elif kind == VULNERABILITY:
                    if components_in:
                        findings.extend(_findings_of(value, index, components, tally))
                    else:
                        waiting.append((index, value))
        except ParseError as exc:
            raise ParseError(f'{filename}: {exc}') from exc
        for index, vuln in waiting:
            findings.extend(_findings_of(vuln, index, components, tally))
        tally.flush(filename)
        return findings
