import io
import unittest
from unittest.mock import MagicMock
from services.parsers.universal import UniversalParser
from models import NativeParserDefinition

class TestUniversalParser(unittest.TestCase):

    def test_parse_json_valid(self):
        mock_def = MagicMock(spec=NativeParserDefinition)
        mock_def.file_format = "json"
        mock_def.findings_path = "$.vulns[*]"
        mock_def.field_mappings = {
            "title": "id",
            "severity": "sev",
            "description": "desc",
            "cve": "cve"
        }
        mock_def.severity_mapping = {"1": "High", "2": "Medium"}

        json_content = """
        {
            "vulns": [
                {"id": "VULN-01", "sev": "1", "desc": "SQL Injection", "cve": "CVE-2026-01"},
                {"id": "VULN-02", "sev": "2", "desc": "XSS", "cve": "CVE-2026-02"}
            ]
        }
        """
        parser = UniversalParser(mock_def)
        findings = parser.parse(io.StringIO(json_content), "test.json")

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].title, "VULN-01")
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(findings[1].title, "VULN-02")
        self.assertEqual(findings[1].severity, "Medium")

    def test_parse_xml_valid(self):
        mock_def = MagicMock(spec=NativeParserDefinition)
        mock_def.file_format = "xml"
        mock_def.findings_path = ".//issue"
        mock_def.field_mappings = {
            "title": "name",
            "severity": "level",
            "description": "details"
        }
        mock_def.severity_mapping = {}

        xml_content = """<?xml version="1.0"?>
        <report>
            <issue>
                <name>Missing Header</name>
                <level>High</level>
                <details>Clickjacking risk</details>
            </issue>
        </report>
        """
        parser = UniversalParser(mock_def)
        findings = parser.parse(io.StringIO(xml_content), "test.xml")

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Missing Header")
        self.assertEqual(findings[0].severity, "High")

    def test_parse_csv_valid(self):
        mock_def = MagicMock(spec=NativeParserDefinition)
        mock_def.file_format = "csv"
        mock_def.field_mappings = {
            "title": "Vulnerability",
            "severity": "Risk",
            "description": "Summary"
        }
        mock_def.severity_mapping = {}

        csv_content = "Vulnerability,Risk,Summary\nSQLi,Critical,DB leak\nXSS,Low,Script alert"
        
        parser = UniversalParser(mock_def)
        findings = parser.parse(io.StringIO(csv_content), "test.csv")

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].title, "SQLi")
        self.assertEqual(findings[0].severity, "Critical")
        self.assertEqual(findings[1].title, "XSS")
        self.assertEqual(findings[1].severity, "Low")

    def test_severity_normalization(self):
        mock_def = MagicMock(spec=NativeParserDefinition)
        mock_def.file_format = "json"
        mock_def.findings_path = "$"
        mock_def.field_mappings = {"severity": "sev"}
        mock_def.severity_mapping = {"S1": "Critical"}

        parser = UniversalParser(mock_def)
        
        # Explicit map
        self.assertEqual(parser._normalize_severity("S1", {"S1": "Critical"}), "Critical")
        # Case insensitive
        self.assertEqual(parser._normalize_severity("s1", {"S1": "Critical"}), "Critical")
        # Standard match
        self.assertEqual(parser._normalize_severity("HighRisk", {}), "High")
        # Fallback
        self.assertEqual(parser._normalize_severity("Random", {}), "Info")

if __name__ == "__main__":
    unittest.main()
