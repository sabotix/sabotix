from .base import BaseScanParser, ParsedFinding

class ParseError(Exception):
    pass

def _predefined_parsers() -> dict:
    """Built-in parsers by the `scan_type` name each one answers to.

    The keys are also the `parser_key` values the scanner catalog may point at
    (`services/scanner_catalog_service.py`), so this is the one list of them.
    """
    from .trivy import TrivyParser
    from .snyk import SnykParser
    from .snyk_code import SnykCodeParser
    from .sarif import SARIFParser
    from .zap import ZAPParser
    from .fortify import FortifyParser
    from .owasp_dep_check import DependencyCheckParser
    from .cyclonedx import CycloneDXParser
    from .secrets import GitleaksParser, TrufflehogParser
    from .osv import OSVParser
    from .semgrep_json import SemgrepJsonParser
    from .bandit import BanditParser
    from .gosec import GosecParser
    from .sonarqube import SonarQubeParser
    from .grype import GrypeParser
    from .npm_audit import NpmAuditParser
    from .pip_audit import PipAuditParser
    from .gitlab import GitLabSecurityReportParser
    from .checkov import CheckovParser
    from .kics import KICSParser
    from .nuclei import NucleiParser
    from .burp import BurpParser
    from .nessus import TenableNessusParser
    from .openvas import OpenVASParser

    return {
        "Trivy Scan": TrivyParser(),
        "Snyk Scan": SnykParser(),
        "SARIF": SARIFParser(),
        "Semgrep": SARIFParser(),
        "Semgrep Scan": SARIFParser(),
        "Semgrep SARIF": SARIFParser(),
        "OSV Scan": OSVParser(),
        "OSV-Scanner": OSVParser(),
        "ZAP Scan": ZAPParser(),
        "Fortify Scan": FortifyParser(),
        "Fortify": FortifyParser(),
        "Fortify (FPR)": FortifyParser(),
        "Dependency Check Scan": DependencyCheckParser(),
        "CycloneDX SBOM": CycloneDXParser(),
        "Gitleaks Scan": GitleaksParser(),
        "Trufflehog Scan": TrufflehogParser(),
        # PARSE-01 (SAST). Keys are DefectDojo's scan_type names.
        "Semgrep JSON Report": SemgrepJsonParser(),
        "Bandit Scan": BanditParser(),
        "Gosec Scanner": GosecParser(),
        "SonarQube Scan": SonarQubeParser(),
        "SonarQube Scan detailed": SonarQubeParser(),
        "Anchore Grype": GrypeParser(),
        "NPM Audit v7+ Scan": NpmAuditParser(),
        "pip-audit Scan": PipAuditParser(),
        "GitLab SAST Report": GitLabSecurityReportParser('sast'),
        "GitLab Dependency Scanning Report": GitLabSecurityReportParser('dependency_scanning'),
        "GitLab Container Scan": GitLabSecurityReportParser('container_scanning'),
        "GitLab Secret Detection Report": GitLabSecurityReportParser('secret_detection'),
        "GitLab DAST Report": GitLabSecurityReportParser('dast'),
        # PARSE-03: the DefectDojo scan_type names, verbatim.
        "Checkov Scan": CheckovParser(),
        "KICS Scan": KICSParser(),
        "Nuclei Scan": NucleiParser(),
        "Burp Scan": BurpParser(),
        "Tenable Scan": TenableNessusParser(),
        "OpenVAS Parser": OpenVASParser(),
        "OpenVAS Parser v2": OpenVASParser(),
        # PARSE-13: DefectDojo's scan_type name. A SARIF subclass: it reads Snyk's own fields (SARIF itself is unchanged).
        "Snyk Code Scan": SnykCodeParser(),
    }


def predefined_parser_keys() -> tuple:
    return tuple(_predefined_parsers())


#: PARSE-06: parser modules that give their findings one severity by rule, not by reading a word
#: (pip-audit: Medium; Gitleaks: Critical; Trufflehog: Critical or High). "Every finding has one
#: severity" is their design, not a sign of a misread, so parser health does not flag it.
#: tests/test_parser_contract.py holds this equal to its NO_SEVERITY_FIELD_MODULES.
FIXED_SEVERITY_MODULES = frozenset({'services.parsers.pip_audit', 'services.parsers.secrets'})


def parser_module(parser_key):
    """The module of the built-in parser `parser_key` names, or None (custom or unknown)."""
    parser = _predefined_parsers().get(parser_key) if parser_key else None
    return type(parser).__module__ if parser is not None else None


def get_parser(scan_type: str, db_session) -> BaseScanParser:
    PREDEFINED_PARSERS = _predefined_parsers()

    if scan_type in PREDEFINED_PARSERS:
        return PREDEFINED_PARSERS[scan_type]
        
    # 2. Query NativeParserDefinition by name (Tier 2)
    from models import NativeParserDefinition
    parser_def = db_session.query(NativeParserDefinition).filter_by(name=scan_type, is_active=True).first()
    
    if parser_def:
        from .universal import UniversalParser
        return UniversalParser(parser_def)
        
    # 4. Raise ParseError("Unknown scan type") if neither
    raise ParseError(f"Unknown scan type: {scan_type}")
