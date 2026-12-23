"""One read of a report, answering both "is it valid and complete?" and "what did it find?".

`SinglePassParser` is the base of the PARSE-03 parsers (Checkov, KICS, Nuclei,
Burp, Nessus, OpenVAS). A subclass implements one method, `_read`, which returns
a `ReportRead` and raises `ParseError` for anything malformed. From it:

- `describe_report` answers the completeness question without logging;
- `parse` returns the findings, or raises `ParseError` for a rejected report;
- `parse_report` does both in ONE pass. The base class validates and then
  parses, which reads a large XML report twice; here the import reads it once.

Also the identity helpers these parsers share. `collapse_same_identity`, which
`disambiguate` ends with, is in `identity.py` with the other ways to keep one
row per identity (PARSE-10, part 3).
"""
import hashlib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import ParseError
from .base import BaseScanParser, ScanParseResult, _scanned_classes_from_coverage
from .identity import collapse_same_identity


@dataclass
class ReportRead:
    findings: list = field(default_factory=list)
    format_valid: bool | None = True
    scan_complete: bool | None = None
    diagnostics: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)


class SinglePassParser(BaseScanParser):
    def _read(self, file_obj, filename: str, *, log: bool) -> ReportRead:
        """Read the whole report. Raise `ParseError` when it is not this tool's
        well-formed output. `log` is False when only completeness is asked for,
        so per-import warnings are written once."""
        raise NotImplementedError

    def _safe_read(self, file_obj, filename, *, log):
        try:
            file_obj.seek(0)
        except Exception:
            pass
        try:
            return self._read(file_obj, filename, log=log)
        except ParseError as exc:
            return ReportRead(format_valid=False, diagnostics=[str(exc)])

    def describe_report(self, file_obj, filename: str):
        read = self._safe_read(file_obj, filename, log=False)
        return read.format_valid, read.scan_complete, list(read.diagnostics), dict(read.coverage)

    def parse(self, file_obj, filename: str):
        read = self._safe_read(file_obj, filename, log=True)
        if read.format_valid is False:
            raise ParseError('; '.join(read.diagnostics) or f'{filename} is not a valid report')
        return read.findings

    def parse_report(self, file_obj, filename: str) -> ScanParseResult:
        read = self._safe_read(file_obj, filename, log=True)
        if read.format_valid is False:
            return ScanParseResult(findings=[], format_valid=False, scan_complete=read.scan_complete,
                                   diagnostics=list(read.diagnostics), coverage=dict(read.coverage))
        return ScanParseResult(findings=read.findings, format_valid=read.format_valid,
                               scan_complete=read.scan_complete, diagnostics=list(read.diagnostics),
                               coverage=dict(read.coverage),
                               scanned_classes=_scanned_classes_from_coverage(read.coverage))


# ---------------------------------------------------------------------------
# Identity helpers
# ---------------------------------------------------------------------------

def disambiguate(findings, suffix_of):
    """Tell apart findings that share a `unique_id_from_tool` but are different issues.

    Only a group of two or more is touched: each member's identity gets
    `|<suffix_of(finding)>`, so a finding that is unique in its report keeps
    the short, stable identity. Members still equal after the suffix are one
    issue reported twice and are collapsed.
    """
    groups = {}
    for finding in findings:
        groups.setdefault(finding.unique_id_from_tool, []).append(finding)
    for uid, group in groups.items():
        if len(group) > 1:
            for finding in group:
                finding.unique_id_from_tool = f'{uid}|{suffix_of(finding)}'
    return collapse_same_identity(findings)


def short_hash(text: str) -> str:
    """8 hex characters of SHA-256: a stable suffix, not a secret."""
    return hashlib.sha256((text or '').encode('utf-8', errors='replace')).hexdigest()[:8]


def url_location(value: str) -> str:
    """Where a web finding was observed: scheme, host, port and path, no query.

    The query and fragment carry the payload a scanner sent (an OAST host that
    changes every run, an injected string), which is evidence rather than
    identity. Scheme and host are case-folded; the path is not. A value that is
    not a URL (`host:port` from a network check) is only case-folded.
    """
    from .zap import normalize_uri

    raw = (value or '').strip()
    if not raw:
        return ''
    if '://' not in raw:
        return raw.lower()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    stripped = f'{parts.scheme}://{parts.netloc}{parts.path or "/"}'
    return normalize_uri(stripped)


def bounded(text, limit: int) -> str:
    text = (text or '').strip()
    if len(text) <= limit:
        return text
    return text[:limit] + ' [truncated]'
