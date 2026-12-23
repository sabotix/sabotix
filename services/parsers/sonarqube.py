"""SonarQube findings exported to JSON, scan type "SonarQube Scan".

Two of the formats DefectDojo accepts under this name (both JSON):

* **Web API export**: a saved response of ``/api/issues/search`` (``issues``) or
  ``/api/hotspots/search`` (``hotspots``), with ``paging`` and ``components``.
  A pipeline may merge both lists into one file.
* **sonar-report JSON** (soprasteria/sonar-report ``--save-report-json``):
  ``issues`` with ``rules`` (``htmlDesc``) and ``hotspotKeys`` naming which of
  the issues are security hotspots.

Not accepted: the ZIP of several API responses, the sonar-report HTML page, and
"SonarQube API Import" (a network call).

What becomes a finding (PARSE-01, organizer decision Q5): VULNERABILITY issues
and security hotspots that are still open. BUG and CODE_SMELL issues, resolved
or closed issues and reviewed hotspots are skipped and counted in the report's
diagnostics. Each open issue or hotspot is one finding: its identity is
SonarQube's own key, which SonarQube carries across analyses and line moves.
DefectDojo's plain "SonarQube Scan" aggregates per file instead; that would
collapse distinct issues into one finding.

A format without the key falls back to ``rule|file|line|<12 hex of the message's
sha256>``. That identity moves with the line, which is the price of not having
SonarQube's own tracking.
"""
import hashlib
import html
import re
from collections import Counter

from . import ParseError
from .base import BaseScanParser, ParsedFinding, load_json_report
from .identity import one_per_identity
from .sast_common import as_list, cwe_number, source_path
from .severity_words import SEVERITIES, SeverityWords

#: The legacy issue severities, sonar-report's reading of them (BLOCKER is
#: Critical, CRITICAL is High), plus the words SonarQube 10.x uses for impacts
#: and hotspot probability.
_SEVERITY = SeverityWords('SonarQubeParser', {
    'blocker': 'Critical', 'critical': 'High', 'major': 'Medium', 'minor': 'Low', 'info': 'Info',
    'high': 'High', 'medium': 'Medium', 'low': 'Low',
})

API = 'api'
SONAR_REPORT = 'sonar-report'

_SKIPPED_TYPES = ('BUG', 'CODE_SMELL')
_CLOSED_STATUSES = frozenset({'RESOLVED', 'CLOSED'})
_CWE_IN_TEXT = re.compile(r'CWE-(\d+)', re.IGNORECASE)
_TAG = re.compile(r'<[^>]+>')
#: Tags that end a block of text: they become a space, every other tag nothing,
#: so `be <b>dangerous</b>.` reads `be dangerous.`.
_BLOCK_TAG = re.compile(r'<\s*(?:/?(?:p|div|li|ul|ol|h\d|pre|tr|td|table)|br)\b[^>]*>', re.IGNORECASE)


def _format(data):
    """(format, reason) — which export this is, or (None, why not)."""
    if not isinstance(data, dict):
        return None, 'top level is not a SonarQube export object'
    lists = [k for k in ('issues', 'hotspots') if k in data]
    if any(not isinstance(data[k], list) for k in lists):
        return None, '"issues"/"hotspots" is not a list'
    if isinstance(data.get('paging'), dict) and lists:
        return API, ''
    if 'issues' in data and ('hotspotKeys' in data or ('projectName' in data and 'date' in data)):
        return SONAR_REPORT, ''
    return None, 'neither a SonarQube Web API export (paging + issues/hotspots) nor a sonar-report JSON'


def _malformed(data):
    """Why this export cannot be read, or ''. Keys must be strings: they are set
    members and dict keys below, and SonarQube never writes anything else."""
    for index, issue in enumerate(data.get('issues') or []):
        if not isinstance(issue, dict) or not isinstance(issue.get('rule'), str) or not issue.get('rule'):
            return f'issues[{index}] has no rule'
        if not isinstance(issue.get('key', ''), str):
            return f'issues[{index}].key is not a string'
    for index, hotspot in enumerate(data.get('hotspots') or []):
        if not isinstance(hotspot, dict) or not isinstance(hotspot.get('ruleKey') or hotspot.get('rule'), str):
            return f'hotspots[{index}] has no ruleKey'
        if not isinstance(hotspot.get('key', ''), str):
            return f'hotspots[{index}].key is not a string'
    hotspot_keys = data.get('hotspotKeys', [])
    if not isinstance(hotspot_keys, list) or not all(isinstance(k, str) for k in hotspot_keys):
        return 'hotspotKeys is not a list of issue keys'
    for index, component in enumerate(_components_list(data)):
        if isinstance(component, dict) and not isinstance(component.get('key', ''), str):
            return f'components[{index}].key is not a string'
    return ''


def _components_list(data):
    """`components` when it is a list; anything else is no component block."""
    components = data.get('components')
    return components if isinstance(components, list) else []


def _select(data, fmt):
    """(open security items, skipped counts). One reading for describe and parse."""
    selected, skipped = [], Counter()
    hotspot_keys = set(data.get('hotspotKeys') or []) if fmt == SONAR_REPORT else set()

    for issue in data.get('issues') or []:
        issue_type = str(issue.get('type') or '').upper()
        if fmt == SONAR_REPORT:
            # sonar-report exports security issues only; hotspotKeys says which.
            kind = 'hotspot' if issue.get('key') in hotspot_keys else 'issue'
        elif issue_type == 'SECURITY_HOTSPOT':
            kind = 'hotspot'
        elif issue_type == 'VULNERABILITY' or (not issue_type and _has_security_impact(issue)):
            kind = 'issue'
        else:
            skipped[issue_type or 'untyped non-security issue'] += 1
            continue
        status = str(issue.get('status') or '').upper()
        if kind == 'hotspot' and status == 'REVIEWED':
            skipped['reviewed hotspot'] += 1
            continue
        if kind == 'issue' and (issue.get('resolution') or status in _CLOSED_STATUSES):
            skipped['resolved'] += 1
            continue
        selected.append((kind, issue))

    for hotspot in data.get('hotspots') or []:
        if str(hotspot.get('status') or '').upper() == 'REVIEWED':
            skipped['reviewed hotspot'] += 1
            continue
        selected.append(('hotspot', hotspot))
    return selected, skipped


def _has_security_impact(issue):
    return any(isinstance(i, dict) and str(i.get('softwareQuality', '')).upper() == 'SECURITY'
               for i in as_list(issue.get('impacts')))


def _skipped_note(skipped):
    order = [*_SKIPPED_TYPES, 'resolved', 'reviewed hotspot']
    words = sorted(skipped, key=lambda w: (order.index(w) if w in order else len(order), w))
    return 'skipped (not imported): ' + ', '.join(f'{skipped[w]} {w}' for w in words)


def _paging_complete(data):
    """(complete, note) from the Web API paging block."""
    paging = data.get('paging') if isinstance(data.get('paging'), dict) else {}
    try:
        index = int(paging.get('pageIndex', data.get('p', 1)))
        size = int(paging.get('pageSize', data.get('ps', 0)))
        total = int(paging.get('total', data.get('total', 0)))
    except (TypeError, ValueError):
        return False, 'paging is unreadable'
    if index != 1 or total > size:
        return False, f'page {index} of a result set of {total} with {size} per page: not the whole list'
    return True, ''


class SonarQubeParser(BaseScanParser):

    reads_source_paths = True    # IAV-11: `source_root` applies

    def describe_report(self, file_obj, filename: str):
        """Web API export: complete only when it holds the whole result set
        (page 1, total within the page size) AND both lists. An issues-only
        file says nothing about hotspots and a hotspots-only file nothing about
        issues, and both kinds share one stream, so either alone may not close.
        sonar-report JSON is the full security export (it pages itself)."""
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            return False, None, diagnostics, {}
        fmt, reason = _format(data)
        if fmt is None:
            return False, None, [reason], {}
        problem = _malformed(data)
        if problem:
            return False, None, [problem], {}

        selected, skipped = _select(data, fmt)
        coverage = {'format': fmt, 'findings': len(selected), 'skipped': sum(skipped.values())}
        notes = [_skipped_note(skipped)] if skipped else []
        if fmt == SONAR_REPORT:
            return True, True, notes, coverage

        complete, note = _paging_complete(data)
        if not complete:
            return True, None, [note] + notes, coverage
        missing = [k for k in ('issues', 'hotspots') if k not in data]
        if missing:
            held = 'issues' if missing == ['hotspots'] else 'hotspots'
            return True, None, [f'file holds {held} only; {missing[0]} were not exported, so it is complete '
                                f'for {held} alone and may not close findings'] + notes, coverage
        return True, True, notes, coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        data, diagnostics = load_json_report(file_obj)
        fmt, reason = _format(data) if data is not None else (None, '; '.join(diagnostics))
        if fmt is None:
            raise ParseError(f'{filename}: not a SonarQube JSON export ({reason})')
        problem = _malformed(data)
        if problem:
            raise ParseError(f'{filename}: {problem}')

        components = {c.get('key'): c for c in _components_list(data) if isinstance(c, dict)}
        rules = data.get('rules') if isinstance(data.get('rules'), dict) else {}
        tally = _SEVERITY.tally()
        findings = []
        selected, _skipped = _select(data, fmt)
        for kind, item in selected:
            findings.append(self._finding(kind, item, data, components, rules, tally))
        tally.flush(filename)
        return one_per_identity(findings)

    def _finding(self, kind, item, data, components, rules, tally) -> ParsedFinding:
        rule = str(item.get('ruleKey') or item.get('rule'))
        file_path = _file_path(item, data, components)
        line = _line(item)
        message = str(item.get('message') or '')

        rule_info = rules.get(rule) if isinstance(rules.get(rule), dict) else {}
        rule_name = str(rule_info.get('name') or item.get('description') or '')
        rule_text = _text(rule_info.get('htmlDesc'))
        cwe_match = _CWE_IN_TEXT.search(message) or _CWE_IN_TEXT.search(str(rule_info.get('htmlDesc') or ''))

        key = str(item.get('key') or '').strip()
        if key:
            unique_id = f'{rule}|{key}'
        else:
            digest = hashlib.sha256(message.encode('utf-8')).hexdigest()[:12]
            unique_id = f'{rule}|{file_path}|{line}|{digest}'

        parts = [f'<p>{html.escape(message)}</p>',
                 f'<p>Rule: <code>{html.escape(rule)}</code>{" " + html.escape(rule_name) if rule_name else ""}</p>']
        if rule_text:
            parts.append(f'<p>{html.escape(rule_text)}</p>')

        tags = ['sast', 'sonarqube']
        if kind == 'hotspot':
            tags.append('hotspot')
            category = str(item.get('securityCategory') or '').strip().lower()
            if category:
                tags.append(f'sonar-category:{category}')
            word = item.get('vulnerabilityProbability') or item.get('severity')
            severity = tally.read(word)
        else:
            tags.append('sonar-type:vulnerability')
            severity = self._issue_severity(item, tally)

        return ParsedFinding(
            title=f'{rule}: {message or rule_name or "SonarQube issue"}'[:510],
            severity=severity,
            description=''.join(parts),
            refs=str(item.get('link') or ''),
            file_path=file_path,
            line=line,
            cwe=cwe_number(cwe_match.group(1)) if cwe_match else '',
            unique_id_from_tool=unique_id,
            tags=tags,
        )

    @staticmethod
    def _issue_severity(issue, tally):
        """The issue's own severity; without one (SonarQube 10.x may omit it),
        the most severe of its impacts."""
        if issue.get('severity'):
            return tally.read(issue.get('severity'))
        impacts = [i.get('severity') for i in as_list(issue.get('impacts')) if isinstance(i, dict)]
        known = [_SEVERITY.lookup(word) for word in impacts if _SEVERITY.lookup(word)]
        if known:
            return min(known, key=SEVERITIES.index)
        return tally.read(impacts[0] if impacts else '')


def _file_path(item, data, components):
    component = str(item.get('component') or '')
    known = components.get(component) or {}
    if known.get('path'):
        return source_path(known['path'])
    project = str(item.get('project') or data.get('sonarComponent') or '')
    if project and component.startswith(project + ':'):
        return source_path(component[len(project) + 1:])
    prefix, sep, rest = component.partition(':')
    if sep and '/' not in prefix:
        return source_path(rest)
    return source_path(component)


def _line(item):
    line = item.get('line')
    if isinstance(line, int):
        return line
    text_range = item.get('textRange') if isinstance(item.get('textRange'), dict) else {}
    start = text_range.get('startLine')
    return start if isinstance(start, int) else None


def _text(markup):
    """Plain text of a rule's htmlDesc, up to its "See" section, trimmed."""
    if not markup:
        return ''
    body = re.split(r'<h2>\s*See', str(markup), maxsplit=1)[0]
    text = html.unescape(_TAG.sub('', _BLOCK_TAG.sub(' ', body)))
    return re.sub(r'\s+', ' ', text).strip()[:2000]
