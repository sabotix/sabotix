import json
import csv
import io
from typing import List
import defusedxml.ElementTree as ET
from jsonpath_ng import parse as parse_jsonpath

from . import ParseError
from .base import BaseScanParser, ParsedFinding, report_line_number, without_bom
from models import NativeParserDefinition
from services.parser_definition_schema import is_v2

class UniversalParser(BaseScanParser):
    def __init__(self, parser_def: NativeParserDefinition):
        self.parser_def = parser_def

    def describe_report(self, file_obj, filename: str):
        """A custom parser definition only knows the declared container format
        (JSON/XML/CSV) — it has no scanner-specific markers to check and nothing
        that tells it whether the run finished. So it vouches for the format when
        the payload parses, and leaves completeness UNKNOWN, which denies
        close-old authority. An admin-defined parser must not be able to close
        findings on the strength of a container that merely parsed.

        A v2 row (`schema_version == 2`, PARSE-14) is read by `universal_v2`; the v1 reading below is unchanged.
        """
        if is_v2(self.parser_def):
            return self._describe_v2(file_obj, filename)
        content = file_obj.read()
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='replace')
        if not (content or '').strip():
            return False, None, ['report is empty'], {}

        fmt = str(self.parser_def.file_format).lower()
        try:
            if fmt == 'json':
                json.loads(without_bom(content))   # PARSE-09 part 2: RFC 8259 lets a reader ignore the mark
            elif fmt == 'xml':
                ET.fromstring(content.encode('utf-8'))
            elif fmt == 'csv':
                rows = list(csv.reader(io.StringIO(content)))
                if not rows:
                    return False, None, ['CSV contains no rows at all (not even a header)'], {}
            else:
                return False, None, [f'unsupported custom parser format: {fmt}'], {}
        except Exception as exc:
            return False, None, [f'payload is not valid {fmt}: {exc}'], {}

        return True, None, [
            f"custom parser '{self.parser_def.name}' cannot determine scan completeness"
        ], {}

    def _describe_v2(self, file_obj, filename):
        from .universal_v2 import load_payload
        doc = self.parser_def.definition
        try:
            load_payload(doc.get('file_format'), file_obj.read(), filename)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        return True, None, [
            f"custom parser '{self.parser_def.name}' cannot determine scan completeness"
        ], {}

    def parse(self, file_obj, filename: str) -> List[ParsedFinding]:
        if is_v2(self.parser_def):
            from .universal_v2 import run_definition
            scanner = getattr(self.parser_def, 'name', None) or 'custom'
            return run_definition(self.parser_def.definition, file_obj.read(), filename, scanner=scanner).findings
        fmt = str(self.parser_def.file_format).lower()
        content = file_obj.read()

        if isinstance(content, bytes):
            content_str = content.decode("utf-8", errors="ignore")
        else:
            content_str = content

        if fmt == "json":
            return self._parse_json(content_str)
        elif fmt == "xml":
            return self._parse_xml(content_str)
        elif fmt == "csv":
            return self._parse_csv(content_str)
        else:
            raise ValueError(f"Unsupported custom parser format: {fmt}")

    def _parse_json(self, content: str) -> List[ParsedFinding]:
        findings = []
        data = json.loads(without_bom(content))
        
        path_expr = self.parser_def.findings_path or "$"
        jsonpath_expr = parse_jsonpath(path_expr)
        matches = jsonpath_expr.find(data)
        
        # Gather finding objects
        finding_items = []
        for match in matches:
            if isinstance(match.value, list):
                finding_items.extend(match.value)
            else:
                finding_items.append(match.value)

        for item in finding_items:
            findings.append(self._map_item_to_finding(item, "json"))

        return findings

    def _parse_xml(self, content: str) -> List[ParsedFinding]:
        findings = []
        root = ET.fromstring(content)
        
        path_expr = self.parser_def.findings_path or "."
        matches = root.findall(path_expr)
        
        for match in matches:
            findings.append(self._map_item_to_finding(match, "xml"))

        return findings

    def _parse_csv(self, content: str) -> List[ParsedFinding]:
        findings = []
        f = io.StringIO(content)
        reader = csv.DictReader(f)
        
        for row in reader:
            findings.append(self._map_item_to_finding(row, "csv"))
            
        return findings

    def _map_item_to_finding(self, item, fmt: str) -> ParsedFinding:
        mappings = self.parser_def.field_mappings or {}
        sev_map = self.parser_def.severity_mapping or {}
        
        title = self._get_value(item, mappings.get("title"), fmt, "Universal Finding")
        raw_sev = self._get_value(item, mappings.get("severity"), fmt, "Info")
        severity = self._normalize_severity(raw_sev, sev_map)
        
        description = self._get_value(item, mappings.get("description"), fmt, "")
        mitigation = self._get_value(item, mappings.get("mitigation"), fmt, "")
        refs = self._get_value(item, mappings.get("refs"), fmt, "")
        component_name = self._get_value(item, mappings.get("component_name"), fmt, "")
        component_version = self._get_value(item, mappings.get("component_version"), fmt, "")
        file_path = self._get_value(item, mappings.get("file_path"), fmt, "")
        cve = self._get_value(item, mappings.get("cve"), fmt, "")
        cwe = self._get_value(item, mappings.get("cwe"), fmt, "")
        
        line_val = self._get_value(item, mappings.get("line"), fmt, None)
        line = report_line_number(line_val)

        unique_id = self._get_value(item, mappings.get("unique_id"), fmt, "")
        
        return ParsedFinding(
            title=title,
            severity=severity,
            description=description,
            mitigation=mitigation,
            refs=refs,
            component_name=component_name,
            component_version=component_version,
            file_path=file_path,
            line=line,
            cve=cve,
            cwe=cwe,
            unique_id_from_tool=unique_id,
            tags=["universal-parser"]
        )

    def _get_value(self, item, mapping_path: str | None, fmt: str, fallback):
        if not mapping_path:
            return fallback
            
        if fmt == "json":
            try:
                expr = parse_jsonpath(mapping_path)
                matches = expr.find(item)
                if matches:
                    return matches[0].value
            except Exception:
                pass
        elif fmt == "xml":
            try:
                # Treat as XPath
                return item.findtext(mapping_path, fallback)
            except Exception:
                pass
        elif fmt == "csv":
            return item.get(mapping_path, fallback)
            
        return fallback

    def _normalize_severity(self, raw_sev: str, sev_map: dict) -> str:
        raw_sev_str = str(raw_sev).strip()
        # 1. Explicit mapping
        if raw_sev_str in sev_map:
            return sev_map[raw_sev_str]
            
        # 2. Case-insensitive explicit mapping
        for k, v in sev_map.items():
            if str(k).lower() == raw_sev_str.lower():
                return v
                
        # 3. Default standard checks
        raw_sev_lower = raw_sev_str.lower()
        if "critical" in raw_sev_lower: return "Critical"
        if "high" in raw_sev_lower: return "High"
        if "medium" in raw_sev_lower: return "Medium"
        if "low" in raw_sev_lower: return "Low"
        
        return "Info"
