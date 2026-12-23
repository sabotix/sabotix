"""ADV-12 — a finding's advisory identity, and the one rule for its effective CVE.

About 3,300 SCA findings (Trivy, Dependency-Check) carry only a GitHub advisory id (`GHSA-…`) and an empty `cve`, so
EPSS/KEV, the advisory evidence and the CVE page all passed them by. Our own `n_advisory_intel` knows the CVE of most
of those advisories. User decision (2026-09-29, "b"): the finding's `cve` stays exactly what the scanner said; the CVE
we resolve lives in its own column, `n_finding.resolved_cve`, next to the scanner's advisory id, `advisory_id`.

Rules this module keeps:

* **One rule for "the finding's CVE"**: the scanner's `cve` when it is not blank, as stored; otherwise
  `resolved_cve`. `effective_cve()` for objects and dicts, `effective_cve_expr()` / `effective_cve_equals()` for SQL.
  A read site that means "the CVE this finding is about" goes through these; one that means "what the scanner said"
  (dedup, auto-RA rules, the edit form) keeps reading `cve`.
* **A GHSA resolves only to exactly one CVE.** An advisory the table lists with several CVEs stays unresolved: the
  page names the advisory and says the CVE is ambiguous; nothing guesses.
* **Import, backfill and advisory sync use the same resolver** (`resolve_ghsa_cves`), so they cannot disagree.
* **No network.** Resolution reads the local table only.
"""
import logging
import re

from sqlalchemy import and_, case, func, or_
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

# GitHub's advisory ids: three groups of four from a 20-letter alphabet (no vowels, no look-alikes).
_GHSA_ALPHABET = '23456789cfghjmpqrvwx'
_GHSA_EXACT_RE = re.compile(rf'^ghsa((?:-[{_GHSA_ALPHABET}]{{4}}){{3}})$', re.IGNORECASE)
_GHSA_SEARCH_RE = re.compile(rf'(?<![0-9a-z])ghsa(?:-[{_GHSA_ALPHABET}]{{4}}){{3}}(?![0-9a-z-])', re.IGNORECASE)
_CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')
_CHUNK = 1000

# OSV's own id prefixes (https://ossf.github.io/osv-schema/, "id"; the ids as `n_advisory_intel.advisory_id` stores them,
# upper case): MAL-2026-2144 (malicious packages), PYSEC-2023-74, GO-2023-1930, RUSTSEC-2023-0001, OSV-2020-1234
# (OSS-Fuzz), GSD-2021-1000001 (Global Security Database), DRUPAL-<CORE|CONTRIB>-2022-040 and EEF-CVE-2023-42445
# (the Erlang Ecosystem Foundation). Every shape is `<prefix>-<year>-<number>`; GHSA has its own rule above.
_OSV_ID_RE = re.compile(
    r'^(?:(?:MAL|PYSEC|GO|RUSTSEC|OSV|GSD)|DRUPAL-[A-Z]{3,10}|EEF-CVE)-\d{4}-\d{1,10}$')
MALICIOUS_PREFIX = 'MAL-'


def normalize_ghsa_id(raw):
    """`raw` as GitHub writes it (`GHSA-` + lower-case groups), or None when it is not a GHSA id."""
    if not isinstance(raw, str):
        return None
    match = _GHSA_EXACT_RE.match(raw.strip())
    return f"GHSA{match.group(1).lower()}" if match else None


def normalize_osv_id(raw):
    """`raw` as OSV and `n_advisory_intel` write it (upper case), or None when it is not one of OSV's own ids.

    MAL, PYSEC, GO, RUSTSEC, DRUPAL, OSV, EEF and GSD. A GHSA id is `normalize_ghsa_id`'s, a CVE id is a CVE page's.
    """
    if not isinstance(raw, str):
        return None
    candidate = raw.strip().upper()
    return candidate if _OSV_ID_RE.match(candidate) else None


def normalize_advisory_id(raw):
    """The canonical id of an advisory that has an in-app page: a GHSA id or one of OSV's own ids, else None."""
    return normalize_ghsa_id(raw) or normalize_osv_id(raw)


def is_malicious_package_id(advisory_id):
    """Whether `advisory_id` is an OSV malicious-package record (`MAL-`): the package itself is hostile."""
    return isinstance(advisory_id, str) and advisory_id.startswith(MALICIOUS_PREFIX)


def _valid_cve(raw):
    candidate = (raw or '').strip().upper() if isinstance(raw, str) else ''
    return candidate if _CVE_RE.match(candidate) else None


def ghsa_from_stored_fields(unique_id_from_tool, title):
    """The GHSA id of an already-imported finding, from the fields its parser built, or None.

    For rows imported before `advisory_id` existed. `unique_id_from_tool` first, as whole `|`-separated segments
    (Trivy `target|ID|pkg`, Dependency-Check `path|ID`); otherwise the title, which the same parsers build as
    `<package> - <ID>`. In production (2026-09-29) the two never disagreed, and the id was only in the title for
    1,772 of 3,274 such findings. A title with two different GHSA ids is not one advisory, so it gives nothing.
    """
    for segment in str(unique_id_from_tool or '').split('|'):
        ghsa = normalize_ghsa_id(segment)
        if ghsa:
            return ghsa
    found = {normalize_ghsa_id(m.group(0)) for m in _GHSA_SEARCH_RE.finditer(str(title or ''))}
    return found.pop() if len(found) == 1 else None


def _get(obj, key):
    if isinstance(obj, dict):
        return obj.get(key)
    return getattr(obj, key, None)


def effective_cve(finding):
    """The CVE `finding` is about: the scanner's `cve` when not blank (as stored), else `resolved_cve`, else None.

    Works on a NativeFinding, a ParsedFinding-like object and the finding dicts the services build.
    """
    cve = _get(finding, 'cve')
    if isinstance(cve, str) and cve.strip():
        return cve
    return _get(finding, 'resolved_cve') or None


def advisory_cve(cve):
    """The stored form of a CVE in `n_advisory_intel.cve`: stripped and upper case; '' for none.

    The one normaliser of the table's only writer (`vuln_intel_service._upsert_advisory_batch`). Readers rely on it:
    they compare the column with upper-cased input, so an index on `cve` serves them. `upper(cve)` in a reader would
    scan the table.
    """
    return (cve or '').strip().upper()


def advisory_lookup_key(cve, advisory_id):
    """The key `n_advisory_intel` is read by: `cve` (upper-cased) when not blank, else the normalized GHSA id, else None.

    ADV-17: the one rule for the AI advisory evidence (`collect_advisory_evidence`) and the deterministic verdict judge
    (`advisory_verdict_service.verdict_lookup_key`), so the two cannot look the same finding up by different ids. Both
    pass `effective_cve(finding)` and the finding's `advisory_id`: a GHSA-only finding whose advisory resolves to one
    CVE is read by that CVE, one whose advisory has no (or several) CVEs by the GHSA itself.
    """
    key = cve.strip().upper() if isinstance(cve, str) else ''
    return key or normalize_ghsa_id(advisory_id)


def finding_advisory_lookup_key(finding):
    """`advisory_lookup_key` for a NativeFinding or finding-like object: its effective CVE, else its advisory id."""
    return advisory_lookup_key(effective_cve(finding), _get(finding, 'advisory_id'))


def _scanner_cve_blank():
    from models.native import NativeFinding
    return func.coalesce(func.btrim(NativeFinding.cve), '') == ''


def effective_cve_expr():
    """SQL for `effective_cve()`: `cve` unless blank, else `resolved_cve`. For joins to n_vuln_intel."""
    from models.native import NativeFinding
    return case((_scanner_cve_blank(), NativeFinding.resolved_cve), else_=NativeFinding.cve)


def effective_cve_equals(cve):
    """SQL predicate "this finding is about `cve`", written so the indexes on `cve` and `resolved_cve` both serve it."""
    from models.native import NativeFinding
    return or_(NativeFinding.cve == cve, and_(NativeFinding.resolved_cve == cve, _scanner_cve_blank()))


def effective_cve_in(cves):
    """SQL predicate "this finding is about one of `cves`"."""
    from models.native import NativeFinding
    cves = list(cves)
    return or_(NativeFinding.cve.in_(cves), and_(NativeFinding.resolved_cve.in_(cves), _scanner_cve_blank()))


def _advisory_cves(session, ids):
    """{advisory id: [sorted distinct valid CVEs]} for each canonical id of `ids` the advisory table holds."""
    from models.native import NativeAdvisoryIntel
    ids = sorted(ids)
    found = {}
    for start in range(0, len(ids), _CHUNK):
        rows = (session.query(NativeAdvisoryIntel.advisory_id, NativeAdvisoryIntel.cve)
                .filter(NativeAdvisoryIntel.advisory_id.in_(ids[start:start + _CHUNK]), feed_rows())
                .distinct().all())
        for advisory_id, cve in rows:
            entry = found.setdefault(advisory_id, set())
            valid = _valid_cve(cve)
            if valid:
                entry.add(valid)
    return {advisory: sorted(cves) for advisory, cves in found.items()}


def ghsa_cves(session, ghsa_ids):
    """{ghsa: [sorted distinct valid CVEs]} for every id of `ghsa_ids` the advisory table holds.

    An id the table does not hold is absent; one it holds without a CVE maps to [].
    """
    return _advisory_cves(session, {g for g in (normalize_ghsa_id(i) for i in ghsa_ids or ()) if g})


def resolve_ghsa_cves(session, ghsa_ids):
    """{ghsa: cve} for the ids of `ghsa_ids` whose advisory names exactly one CVE. The only resolver."""
    return {ghsa: cves[0] for ghsa, cves in ghsa_cves(session, ghsa_ids).items() if len(cves) == 1}


def resolve_advisory_cves(session, advisory_ids):
    """`resolve_ghsa_cves` for every advisory id that has an in-app page (a GHSA or one of OSV's own ids).

    Only the advisory page's route reads it (CVP-12). Import, backfill and advisory sync keep resolving GHSA ids alone.
    """
    ids = {a for a in (normalize_advisory_id(i) for i in advisory_ids or ()) if a}
    return {advisory: cves[0] for advisory, cves in _advisory_cves(session, ids).items() if len(cves) == 1}


def describe(session, finding):
    """What the finding page says about a finding's advisory identity, or None when it has none to say.

    `status`: 'scanner' (the scanner gave the CVE), 'resolved', 'ambiguous' (several CVEs), 'no_cve' (the advisory
    has none), 'unknown' (not in this install's table), 'unresolved' (one CVE in the table, not stored yet). One
    SELECT, only for a finding with an advisory id and no stored resolution.
    """
    advisory_id = normalize_advisory_id(_get(finding, 'advisory_id'))      # CVP-12: OSV's own ids have a page too
    if not advisory_id:
        return None
    cve = _get(finding, 'cve')
    if isinstance(cve, str) and cve.strip():
        return {'advisory_id': advisory_id, 'status': 'scanner', 'cve': cve, 'cves': []}
    resolved = _get(finding, 'resolved_cve')
    if resolved:
        return {'advisory_id': advisory_id, 'status': 'resolved', 'cve': resolved, 'cves': [resolved]}
    try:
        with session.begin_nested():
            cves = _advisory_cves(session, {advisory_id}).get(advisory_id)
    except Exception:
        # Not "unknown": a failed read says nothing about the table. The page shows only the advisory link.
        logger.warning("advisory_identity: lookup failed for %s", advisory_id, exc_info=True)
        return {'advisory_id': advisory_id, 'status': 'unresolved', 'cve': None, 'cves': []}
    if cves is None:
        status = 'unknown'
    elif len(cves) > 1:
        status = 'ambiguous'
    elif not cves:
        status = 'no_cve'
    else:
        # One CVE in the table, not stored on the finding yet (the next advisory sync stores it). Scoring does not
        # use it yet, so the page does not claim it either: it shows the advisory, whose page leads to the CVE.
        status = 'unresolved'
    return {'advisory_id': advisory_id, 'status': status, 'cve': None, 'cves': cves or []}


def refresh_resolved_cves(session, ghsa_ids=None):
    """Re-resolve findings whose advisory is one of `ghsa_ids` (all advisory findings when None).

    For the advisory sync and upload: a GHSA often gets its CVE days after it is published, and a later feed can
    drop or change an alias. Only findings whose scanner `cve` is blank are touched, and only where the resolved CVE
    actually changes. Returns {finding_id: (old_cve, new_cve)}; the caller commits and recomputes.
    """
    from models.native import NativeFinding
    wanted = None
    if ghsa_ids is not None:
        wanted = {g for g in (normalize_ghsa_id(i) for i in ghsa_ids) if g}
        if not wanted:
            return {}
    held = [a for (a,) in session.query(NativeFinding.advisory_id)
            .filter(NativeFinding.advisory_id.isnot(None), _scanner_cve_blank()).distinct().all()]
    targets = [a for a in held if wanted is None or a in wanted]
    if not targets:
        return {}
    resolved = resolve_ghsa_cves(session, targets)
    changed = {}
    for start in range(0, len(targets), _CHUNK):
        rows = (session.query(NativeFinding.id, NativeFinding.advisory_id, NativeFinding.resolved_cve)
                .filter(NativeFinding.advisory_id.in_(targets[start:start + _CHUNK]), _scanner_cve_blank())
                .all())
        for finding_id, advisory_id, old in rows:
            new = resolved.get(advisory_id)
            if new != old:
                changed[finding_id] = (old, new)
    for new in {n for _o, n in changed.values()}:
        ids = [fid for fid, (_o, n) in changed.items() if n == new]
        for start in range(0, len(ids), _CHUNK):
            (session.query(NativeFinding).filter(NativeFinding.id.in_(ids[start:start + _CHUNK]))
             .update({NativeFinding.resolved_cve: new}, synchronize_session=False))
    return changed


def backfill(session, batch_size=500):
    """Migration 163: the advisory identity of findings imported before `advisory_id` existed.

    Re-run safe by its scope: only rows with `advisory_id` and `resolved_cve` both NULL, a blank scanner `cve`, not
    manual (a manual title is free text), and a GHSA id somewhere in the uid or title. A row it fills is out of scope
    the next time. The rows whose CVE it resolved are rescored (the intel-change path, in batches); nothing else is,
    and nothing sends a notification. Returns {'identified': n, 'resolved': n, 'recomputed': n}.
    """
    from models.native import NativeFinding
    summary = {'identified': 0, 'resolved': 0, 'recomputed': 0}
    resolved_ids = set()
    resolved_cves = set()
    last_id = 0
    while True:
        rows = (session.query(NativeFinding.id, NativeFinding.unique_id_from_tool, NativeFinding.title)
                .filter(NativeFinding.id > last_id,
                        NativeFinding.advisory_id.is_(None), NativeFinding.resolved_cve.is_(None),
                        _scanner_cve_blank(), NativeFinding.is_manual.is_(False),
                        or_(NativeFinding.unique_id_from_tool.ilike('%ghsa-%'), NativeFinding.title.ilike('%ghsa-%')))
                .order_by(NativeFinding.id).limit(batch_size).all())
        if not rows:
            break
        last_id = rows[-1][0]
        found = {fid: ghsa for fid, uid, title in rows if (ghsa := ghsa_from_stored_fields(uid, title))}
        resolved = resolve_ghsa_cves(session, set(found.values()))
        for fid, ghsa in found.items():
            cve = resolved.get(ghsa)
            (session.query(NativeFinding).filter(NativeFinding.id == fid)
             .update({NativeFinding.advisory_id: ghsa, NativeFinding.resolved_cve: cve}, synchronize_session=False))
            if cve:
                resolved_ids.add(fid)
                resolved_cves.add(cve)
        session.commit()
        summary['identified'] += len(found)
    summary['resolved'] = len(resolved_ids)
    if resolved_ids:
        from services.vuln_intel_service import _recompute_findings_for_cves
        result = _recompute_findings_for_cves(sorted(resolved_cves), session, finding_ids=resolved_ids)
        summary['recomputed'] = result.get('recomputed', 0)
    return summary
