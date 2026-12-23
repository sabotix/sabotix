"""FREV-01 part 4 (owner decision K2): the official score of a CVE may raise a finding's priority and SLA.

The rule
--------
A finding keeps the severity its scanner gave it (`NativeFinding.severity` is never written here). When the
authoritative primary score of the finding's CVE -- the merged CVE record's primary CVSS, from NVD's own score or from a
CNA score NVD's record lists as Primary (`cve_record_service.authoritative_primary`), never a scanner-only or
advisory-only value -- rates **higher** than the scanner's severity, then

* the finding page shows a warning with the source (`routes/projects.py`, `templates/finding.html`);
* the priority engine's *severity* factor takes the official score (`priority_service.compute_priority_breakdown`);
* the SLA policy is read for the higher severity (`recompute_finding_priority`, `SLAService.deadline_for_finding`,
  `retro_sla.plan`).

A lower or equal official score changes nothing.

`effective_severity()` is the one function the three consumers share. It does no query itself when given an
`authority` (from `authority_for_finding`, which reads the batch the caller already loaded with
`priority_service.bulk_lookup_vuln_intel`); a list page never reaches this module.

`sla_divergence_preview()` is the read-only dry run: how many open findings would change priority and SLA, and how many
would be overdue the moment the rule applies.
"""
import logging

logger = logging.getLogger(__name__)

SEVERITY_RANK = {'Info': 0, 'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
#: The `source` `effective_severity` returns when the scanner's severity stands.
SOURCE_SCANNER = 'scanner'


def _get(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def cve_key(finding):
    """The upper-case, stripped CVE the finding is about (`advisory_identity.effective_cve`), or ''."""
    from services.advisory_identity import effective_cve
    cve = effective_cve(finding)
    return cve.strip().upper() if isinstance(cve, str) else ''


def raised_authority(severity, authority):
    """`authority` when its rating is strictly higher than the scanner's `severity`, else None. Never raises."""
    if authority is None or not severity:
        return None
    if SEVERITY_RANK.get(authority.severity, -1) > SEVERITY_RANK.get(severity, 0):
        return authority
    return None


def authority_from_record(record):
    """The `Authority` of an already merged `CveRecord` (the CVE page's), or None."""
    from services.cve_record_service import authoritative_primary
    return authoritative_primary(record.cvss) if record is not None else None


def effective_severity(finding, record=None, authority=None):
    """(severity, source): the higher of the scanner's severity and the CVE's authoritative primary rating.

    `record`: a merged `CveRecord` for the finding's CVE; `authority`: an `Authority` already read for it
    (`authority_for_finding`). With neither, the scanner's severity stands. `source` is `'scanner'`, or the authority's
    label ('NVD', 'NVD, <CNA>') when it is higher. A finding without a severity is returned as it is.
    """
    severity = _get(finding, 'severity')
    if authority is None and record is not None:
        authority = authority_from_record(record)
    raised = raised_authority(severity, authority)
    if raised is None:
        return severity, SOURCE_SCANNER
    return raised.severity, raised.label


def authority_for_finding(session, finding, vuln_intel_map=None, cache=None):
    """The `Authority` for `finding`'s CVE, or None.

    Order: the `authority` carried by `vuln_intel_map` when the batch loaded it (no query); else `cache` (a dict the
    caller keeps across findings, one query per distinct CVE); else one query.
    """
    cve = cve_key(finding)
    if not cve:
        return None
    loaded = getattr(vuln_intel_map, 'authority', None) if vuln_intel_map is not None else None
    if loaded is not None:
        return loaded.get(cve)
    if cache is not None and cve in cache:
        return cache[cve]
    from services.cve_record_service import load_authoritative_primaries
    found = load_authoritative_primaries(session, [cve]).get(cve)
    if cache is not None:
        cache[cve] = found
    return found


def divergence_text(finding, authority):
    """The facts of a raised finding for a note or the page: dict(severity, effective, source, score, rating) or None."""
    raised = raised_authority(_get(finding, 'severity'), authority)
    if raised is None:
        return None
    return {'severity': _get(finding, 'severity'), 'effective': raised.severity, 'source': raised.label,
            'score': raised.score, 'rating': raised.severity}


def sla_note_text(finding, authority, old_deadline, new_deadline):
    """The timeline note for a deadline the rule moved. Stored text, so English like the other system notes."""
    facts = divergence_text(finding, authority)
    was = old_deadline.isoformat() if old_deadline else 'none'
    return (f"SLA deadline moved from {was} to {new_deadline.isoformat()}: the official score "
            f"({facts['source']}, {facts['score']:g} {facts['rating']}) is higher than the scanner's "
            f"{facts['severity']}, so the SLA policy for {facts['effective']} applies. "
            f"The finding's severity stays {facts['severity']}.")


# ---------------------------------------------------------------------------
# Dry run
# ---------------------------------------------------------------------------

_SAMPLE_LIMIT = 25


def sla_divergence_preview(session, batch_size=2000, today=None):
    """What the K2 rule would do to the open findings today, without writing anything: a pure SELECT path.

    Safe to call from a script against production data. Never adds, flushes or commits; `session` is only queried.

    Returns a dict:

    * ``open_with_cve``: open findings (`FindingsService._robust_active_filter`, a CVE, not licence) examined;
    * ``diverging``: of those, the findings whose authoritative primary rating is higher than the scanner's severity;
    * ``priority_changes`` / ``risk_level_changes``: diverging findings whose recomputed priority / risk level differs
      from what the same finding scores today without the official score (so intel drift is not counted);
    * ``sla_changes``: diverging findings whose deadline `recompute_finding_priority` would tighten (or set);
    * ``newly_overdue``: of those, deadlines that would be in the past while the stored one is not (or is missing);
    * ``by_severity``: ``{'Medium->Critical': n, ...}`` over the diverging findings;
    * ``samples``: up to 25 `newly_overdue` findings (id, severities, old and new deadline).
    """
    from datetime import date as date_, timedelta
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
    from services.advisory_identity import effective_cve, effective_cve_expr
    from services.cve_record_service import load_authoritative_primaries
    from services.findings_service import FindingsService
    from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
    from services.priority_service import (PriorityService, _env_score, bulk_lookup_vuln_intel,
                                           compute_priority, compute_risk_level, forces_urgent)
    from services.sla_service import SLAService
    from sqlalchemy import func

    today = today or date_.today()
    result = {'open_with_cve': 0, 'diverging': 0, 'priority_changes': 0, 'risk_level_changes': 0,
              'sla_changes': 0, 'newly_overdue': 0, 'by_severity': {}, 'samples': []}
    priority_service = PriorityService(session)
    has_cve = func.coalesce(effective_cve_expr(), '') != ''
    projects, engines, env_scores, sla_cache = {}, {}, {}, {}
    last_id = 0
    while True:
        rows = (session.query(NativeFinding, NativeEnvironment.product_id)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .filter(FindingsService._robust_active_filter(), has_cve, NativeFinding.id > last_id)
                .order_by(NativeFinding.id.asc()).limit(batch_size).all())
        if not rows:
            break
        last_id = rows[-1][0].id
        rows = [(f, pid) for f, pid in rows if scan_class_from_tags(getattr(f, 'tags', None)) != CLASS_LICENSE]
        result['open_with_cve'] += len(rows)
        authorities = load_authoritative_primaries(session, {cve_key(f) for f, _pid in rows})
        diverging = [(f, pid, authorities[cve_key(f)]) for f, pid in rows
                     if raised_authority(f.severity, authorities.get(cve_key(f))) is not None]
        if not diverging:
            continue
        intel_map = bulk_lookup_vuln_intel((effective_cve(f) for f, _pid, _a in diverging), with_authority=False)
        for finding, project_id, authority in diverging:
            result['diverging'] += 1
            key = f"{finding.severity}->{authority.severity}"
            result['by_severity'][key] = result['by_severity'].get(key, 0) + 1
            if project_id is None:
                continue
            if project_id not in projects:
                projects[project_id] = session.get(NativeProject, project_id)
                engines[project_id] = priority_service.get_engine_for_product(project_id)
                env_scores[project_id] = _env_score(projects[project_id])
            product, engine, env_score = projects[project_id], engines[project_id], env_scores[project_id]
            if product is None or engine is None:
                continue
            base = compute_priority(finding, product, engine, vuln_intel_map=intel_map, env_score=env_score)
            new = compute_priority(finding, product, engine, vuln_intel_map=intel_map, env_score=env_score,
                                   authority=authority)
            kev = bool(_get(intel_map.get(effective_cve(finding)), 'kev_listed', False)) or forces_urgent(finding)
            base_level = compute_risk_level(base, engine, kev_listed=kev)
            new_level = compute_risk_level(new, engine, kev_listed=kev)
            result['priority_changes'] += int(new != base)
            result['risk_level_changes'] += int(new_level != base_level)
            days = SLAService.get_priority_adjusted_sla_days(authority.severity, project_id, new_level, engine.id,
                                                             session=session, cache=sla_cache)
            if days is None:
                continue
            start = finding.sla_start_date or finding.date or today
            new_deadline = start + timedelta(days=days)
            old_deadline = finding.sla_expiration_date
            if old_deadline is not None and new_deadline >= old_deadline:
                continue
            result['sla_changes'] += 1
            if new_deadline < today and (old_deadline is None or old_deadline >= today):
                result['newly_overdue'] += 1
                if len(result['samples']) < _SAMPLE_LIMIT:
                    result['samples'].append({
                        'id': finding.id, 'severity': finding.severity, 'effective': authority.severity,
                        'old_deadline': old_deadline.isoformat() if old_deadline else None,
                        'new_deadline': new_deadline.isoformat()})
    return result
