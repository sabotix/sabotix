"""
CVP-04 — helpers for the CVE-level payload a scanner parser attaches to a finding.

A parser that reads a scanner report (Trivy, Dependency-Check, OSV-Scanner)
puts what the report says about the CVE itself -- dates, every CVSS with its
vector, CWE ids, references -- into `ParsedFinding.cve_record`. ImportService
writes those to `n_cve_source_record` after the import commits
(`services/cve_record_service.py`). The finding's own columns are untouched.

Only parsers of known scanner formats may set `cve_record`: the page shows these
rows without viewer scope, and the universal parser's input is user-written.
"""
import math
import re
from datetime import datetime, timezone

_URL_RE = re.compile(r'^https?://', re.IGNORECASE)


def parse_datetime(value):
    """An ISO-8601 timestamp as a naive UTC datetime, or None.

    A date the UTC conversion cannot hold (`0001-01-01T00:00:00+05:00` is before year 1 in UTC) is as unreadable as
    one that does not parse: `astimezone` raises OverflowError, which must not fail the report around it.
    """
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    # Python < 3.11 rejects fractional seconds that are not 3 or 6 digits.
    text = re.sub(r'\.(\d+)(?=[+-]\d\d:\d\d$|$)', lambda m: '.' + (m.group(1) + '000000')[:6], text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        try:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except (OverflowError, ValueError):
            return None
    return parsed


def rating(score, version):
    """Qualitative severity for a CVSS score ('' when there is no score)."""
    if score is None:
        return ''
    try:
        score = float(score)
    except (TypeError, ValueError, OverflowError):
        return ''
    if str(version).startswith('2'):
        return 'High' if score >= 7.0 else 'Medium' if score >= 4.0 else 'Low'
    if score >= 9.0:
        return 'Critical'
    if score >= 7.0:
        return 'High'
    if score >= 4.0:
        return 'Medium'
    if score > 0:
        return 'Low'
    return 'None'


def version_from_vector(vector, default=''):
    match = re.match(r'CVSS:(\d+(?:\.\d+)?)/', vector or '')
    return match.group(1) if match else default


def cvss_entry(*, version, score, vector, provider, severity=''):
    """One entry of `n_cve_source_record.cvss`, or None when it carries nothing.

    A vector or severity that is not text is read as absent (PARSE-09 part 1: it raised AttributeError, a 500 for
    the import); the parsers note such a value before they get here.
    """
    try:
        score = float(score) if score not in (None, '') else None
    except (TypeError, ValueError, OverflowError):
        score = None
    if score is not None and not (math.isfinite(score) and 0 <= score <= 10):
        # NaN, inf or a score outside CVSS's 0..10 (json.loads accepts NaN and Infinity; PostgreSQL's JSONB refuses
        # them, which would lose the whole source record). The score is dropped and the vector, if any, is kept.
        score = None
    vector = vector.strip() if isinstance(vector, str) else ''
    severity = severity if isinstance(severity, str) else ''
    if score is None and not vector:
        return None
    version = str(version or version_from_vector(vector))
    return {'version': version, 'score': score, 'vector': vector, 'provider': provider,
            'severity': (severity or rating(score, version)).capitalize() if (severity or score is not None) else ''}


def cwe_ids(values):
    """Normalised, de-duplicated `CWE-<n>` ids; NVD placeholders such as NVD-CWE-noinfo are dropped."""
    out = []
    if isinstance(values, (bool, int, float)):
        # Not a list at all (PARSE-09 part 1: iterating it raised TypeError).
        values = None
    for value in values or []:
        match = re.fullmatch(r'\s*(?:CWE-)?(\d{1,6})\s*', str(value), re.IGNORECASE)
        if match:
            cwe = f"CWE-{int(match.group(1))}"
            if cwe not in out:
                out.append(cwe)
    return out


def cwe_list_stated(values):
    """Whether a report's CWE list is a statement about the CWEs (FREV-01 D2), so an empty `cwe_ids` may clear a stored
    one: an empty list, a list with a readable `CWE-<n>`, or an NVD placeholder (NVD-CWE-noinfo, NVD-CWE-Other) is; a
    list whose every entry is unreadable (a 5000-digit number, PARSE-09) is not, as an unreadable date is not."""
    if not isinstance(values, (list, tuple)):
        return False
    entries = [str(value).strip() for value in values if value is not None and str(value).strip()]
    if not entries or cwe_ids(entries):
        return True
    return any(entry.upper().startswith('NVD-CWE-') for entry in entries)


def reference(url, type_='', tags=()):
    """A reference entry. Non-http(s) values are kept out: the page only links http(s) anyway."""
    if not isinstance(url, str):
        return None
    url = url.strip()
    if not url or not _URL_RE.match(url):
        return None
    return {'url': url, 'type': type_ or '', 'tags': [t for t in tags if t]}


def provider_from_nvd_source(source):
    """A CVSS or reference 'source' as NVD lists it (an e-mail or CNA uuid) -> short provider name."""
    source = source.strip().lower() if isinstance(source, str) else ''
    if not source or source in ('nvd@nist.gov', 'nvd'):
        return 'nvd'
    if 'github.com' in source:
        return 'ghsa'
    return source


def drop_empty(record):
    """The record without empty values, or None when only its key is left."""
    cleaned = {k: v for k, v in record.items() if v not in (None, '', [], {})}
    return cleaned if set(cleaned) - {'cve', 'source'} else None


def keep_present(record, present=()):
    """`drop_empty`, except that the keys named in `present` stay even when empty.

    FREV-01 D2: `upsert_source_records` replaces a stored field when the record has its key (an empty list, dict or
    string clears it) and keeps it when the key is absent. A parser names in `present` the fields its report really
    carried (the JSON key or XML element exists and has the right type), so a report that states "no CWE" clears a
    stored CWE and one that never mentions CWEs does not. A date is never listed: a date that is missing or
    unreadable is not a statement that there is none. A listed key whose value is None is sent as an empty value of
    its kind. Returns None when nothing but `cve` and `source` is left.
    """
    empty_of = {'cvss': [], 'cwe_ids': [], 'reference_links': [], 'extra': {}, 'title': '', 'description': ''}
    cleaned = {}
    for key, value in record.items():
        if key in ('cve', 'source') or value not in (None, '', [], {}):
            cleaned[key] = value
        elif key in present:
            cleaned[key] = empty_of.get(key, value) if value is None else value
    return cleaned if set(cleaned) - {'cve', 'source'} else None
