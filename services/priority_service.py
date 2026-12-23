import logging

from flask_babel import gettext

from models import db
from models.native import (
    NativeFinding, NativeProject, NativeEnvironment, NativeEngagement,
    NativePrioritizationEngine, NativeProjectPrioritizationEngine, NativeProductPrioritizationEngine
)
from services.advisory_identity import effective_cve
from services.locale_service import enum_label

logger = logging.getLogger(__name__)


class PriorityService:
    def __init__(self, session=None):
        self.session = session or db.session

    def get_engine_for_product(self, product_id):
        """
        Gets prioritization engine assigned to a Project (NativeProject, table n_product).
        Cascade: Direct Project -> Parent Product Portfolio (NativeProduct) -> Global Default
        """
        if not product_id:
            return self.session.query(NativePrioritizationEngine).filter_by(is_default=True).first()

        # 1. Check direct Project mapping
        mapping = self.session.query(NativeProjectPrioritizationEngine).filter_by(product_id=product_id).first()
        if mapping:
            return self.session.get(NativePrioritizationEngine, mapping.engine_id)

        # 2. Check Parent Product mapping
        project = self.session.get(NativeProject, product_id)
        if project and project.prod_type_id:
            mapping = self.session.query(NativeProductPrioritizationEngine).filter_by(product_type_id=project.prod_type_id).first()
            if mapping:
                return self.session.get(NativePrioritizationEngine, mapping.engine_id)

        # 3. Else fallback to default global engine
        return self.session.query(NativePrioritizationEngine).filter_by(is_default=True).first()

    get_engine_for_project = get_engine_for_product



    def compute_priority(self, finding, product, engine, vuln_intel_map=None, env_score=None):
        return compute_priority(finding, product, engine, vuln_intel_map=vuln_intel_map, env_score=env_score)

    def compute_priority_breakdown(self, finding, product, engine, vuln_intel_map=None, env_score=None, authority=None):
        return compute_priority_breakdown(finding, product, engine, vuln_intel_map=vuln_intel_map, env_score=env_score,
                                          authority=authority)

    def compute_risk_level(self, priority, engine, kev_listed=False):
        return compute_risk_level(priority, engine, kev_listed=kev_listed)


# ---------------------------------------------------------------------------
# Static score tables
# ---------------------------------------------------------------------------

# 0-100, same scale as every other factor — previously 0-1000, which made
# the achievable total dependent on severity's own weight (max = 9*w_severity
# + 100) instead of a fixed, weight-distribution-independent ceiling. See
# compute_priority_breakdown()'s scaling comment for the full explanation.
SEVERITY_SCORES = {
    'Critical': 100,
    'High':     60,
    'Medium':   30,
    'Low':      10,
    'Info':     0,
}

CRITICALITY_SCORES = {
    'very_high': 100,
    'high':      80,
    'medium':    50,
    'low':       20,
    'very_low':  10,
    'none':      0,
}

DATA_CLASS_SCORES = {
    'public':       0,
    'internal':     25,
    'confidential': 60,
    'secret':       100,
}

# Environment name keyword tiers — evaluated in order, highest match wins
ENV_KEYWORDS = [
    (['prod', 'production', 'live', 'prd'],           100),
    (['uat', 'staging', 'stage', 'stg', 'pre', 'preprod'], 60),
    (['qa', 'test', 'tst', 'sit'],                    30),
    (['dev', 'development', 'local', 'sandbox', 'feature'], 10),
]

# Supported compliance frameworks
COMPLIANCE_FRAMEWORKS = ['pci', 'hipaa', 'gdpr', 'sox', 'iso27001', 'fedramp', 'nist']

#: Values some forms have historically submitted for a framework this engine
#: already knows under another name. `_compliance_score` drops anything not in
#: COMPLIANCE_FRAMEWORKS, so a product saved with 'pci_dss' scored zero while the
#: form showed PCI-DSS ticked — and with inheritance that silent zero reached
#: every child project. Normalised on read as well as on write, so rows already
#: stored with the old spelling start scoring without a data migration.
COMPLIANCE_ALIASES = {
    'pci_dss': 'pci',
    'pci-dss': 'pci',
    'iso_27001': 'iso27001',
    'iso-27001': 'iso27001',
}


def normalize_compliance_scope(values):
    """Canonical framework keys, de-duplicated, order preserved. Unknown values
    are dropped here rather than silently contributing nothing later."""
    if not values:
        return []
    if isinstance(values, str):
        import json
        try:
            values = json.loads(values)
        except Exception:
            return []
    seen, out = set(), []
    for value in values:
        key = COMPLIANCE_ALIASES.get(str(value).strip().lower(), str(value).strip().lower())
        if key in COMPLIANCE_FRAMEWORKS and key not in seen:
            seen.add(key)
            out.append(key)
    return out

# Default weights — must sum to 100
# internet_accessible weighted much more heavily (2 -> 15) than before: for
# this business's banking/government client base, an internet-facing
# vulnerability is categorically higher-risk than the same vulnerability on
# an internal-only system (bigger attack surface, higher regulatory
# scrutiny). severity/criticality/compliance/environment were reduced
# proportionally to make room; exploitability/data_classification/has_auth/
# external_audience are unchanged.
DEFAULT_WEIGHTS = {
    'severity':            25,
    'exploitability':      20,
    'criticality':         12,
    'data_classification': 10,
    'compliance':           8,
    'environment':          2,
    'has_auth':             5,
    'external_audience':    3,
    'internet_accessible': 15,
}

# On the genuinely-reachable 0-1000 scale (see compute_priority_breakdown()'s
# scaling comment) — the old defaults (800/500/200) were calibrated against a
# fictional 0-1150 ceiling that was never actually achievable, so
# 'needs_action'/'urgent' were unreachable via normal scoring no matter how
# weights were configured.
DEFAULT_RISK_THRESHOLDS = {'urgent': 700, 'needs_action': 450, 'medium': 200}


# ---------------------------------------------------------------------------
# Core computation
# ---------------------------------------------------------------------------

def compute_priority(finding, product, engine, vuln_intel_map=None, env_score=None, authority=None) -> int:
    """
    Returns 0-1000, genuinely reachable regardless of how an engine's
    weights are distributed (see compute_priority_breakdown()).
    Designed for security/devsecops teams — no finance or user-count inputs.
    """
    total, _components = compute_priority_breakdown(finding, product, engine, vuln_intel_map=vuln_intel_map,
                                                    env_score=env_score, labelled=False, authority=authority)
    return total


def compute_priority_breakdown(finding, product, engine, vuln_intel_map=None, env_score=None, labelled=True,
                               authority=None):
    """Same computation as compute_priority(), but also returns the
    itemized per-factor contributions (for showing "how was this score
    calculated" on the finding detail page). Single source of truth so the
    displayed breakdown can never drift from the actual stored score.

    vuln_intel_map / env_score: optional pre-computed lookups for callers
    scoring MANY findings for the SAME product in a loop (project page,
    bulk recompute, backfill) — both would otherwise run a fresh DB query
    per finding for data that's identical across the whole batch. Confirmed
    in production: scoring 562 findings took 625ms from exactly this N+1
    pattern. Build once via bulk_lookup_vuln_intel()/_env_score(product) and
    pass through; single-finding callers (finding detail page, manual
    create/edit) omit them and get the original per-call lookup behavior.

    Returns (total: int, components: list[dict]) where each component has
    key/label/raw_score/raw_max/weight_pct/contribution.

    Labels are in the request's language (I18N-06) and are plain `str`: a
    lazy string would reach Jinja as safe markup, and the severity comes from
    a scanner. The criticality and data classification words are the
    ENUM_LABELS ones, the same the Risk Context form shows. labelled=False
    (compute_priority, i.e. bulk scoring) builds none: label is None and the
    details stay untranslated.
    """
    if not engine:
        return 0, []

    def _get(obj, key, default=None):
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)

    weights = {**DEFAULT_WEIGHTS, **(engine.weights or {})}

    sev = _get(finding, 'severity', 'Info')
    cvssv3_score = _get(finding, 'cvssv3_score', None)
    epss, kev, epss_source = _resolve_epss_kev(finding, vuln_intel_map)

    from services.effective_severity import cve_key, raised_authority
    if authority is None and getattr(vuln_intel_map, 'authority', None):
        authority = vuln_intel_map.authority.get(cve_key(finding))
    raised = raised_authority(sev, authority)

    # CVSS blending: when the scanner reported a numeric CVSS score, use its
    # finer granularity instead of the coarse categorical bucket — a CVSS
    # 7.0 "High" and an 8.9 "High" previously scored identically. Scaled to
    # the same 0-100 range SEVERITY_SCORES already uses, so nothing else
    # about the weighting math changes. Falls back to the categorical table
    # exactly as before for findings with no CVSS (secrets/SAST findings
    # from scanners that don't emit one, or a manually-created finding with
    # no score set) — SEVERITY_SCORES stays the fallback, not a removal.
    if cvssv3_score is not None:
        severity_score = cvssv3_score * 10
        severity_detail = f"CVSS {cvssv3_score}"
    else:
        severity_score = SEVERITY_SCORES.get(sev, 0)
        severity_detail = None
    if raised is not None:
        # K2: the official score is higher than the scanner's severity -> the severity factor takes the higher value.
        if raised.score * 10 > severity_score:
            severity_score = raised.score * 10
        severity_detail = f"CVSS {raised.score:g} ({raised.label})"
        sev = raised.severity

    exploit_score   = _exploit_score(epss, kev)

    ctx = product.get_effective_risk_context() if hasattr(product, 'get_effective_risk_context') else (product if isinstance(product, dict) else {})
    crit = ctx.get('criticality') if 'criticality' in ctx else _get(product, 'criticality', 'none')
    data_class = ctx.get('data_classification') if 'data_classification' in ctx else _get(product, 'data_classification', 'internal')
    crit = crit or 'none'
    data_class = data_class or 'internal'

    criticality_score = CRITICALITY_SCORES.get(crit, 0)
    data_class_score  = DATA_CLASS_SCORES.get(data_class, 25)
    compliance_score  = _compliance_score(product)
    environment_score = env_score if env_score is not None else _env_score(product)
    has_auth_val      = ctx.get('has_auth') if 'has_auth' in ctx else _get(product, 'has_auth')
    ext_val           = ctx.get('external_audience') if 'external_audience' in ctx else _get(product, 'external_audience')
    net_val           = ctx.get('internet_accessible') if 'internet_accessible' in ctx else _get(product, 'internet_accessible')
    has_auth_score    = 100 if has_auth_val else 0
    ext_score         = 100 if ext_val else 0
    net_score         = 100 if net_val else 0

    exploit_detail = f"EPSS {epss*100:.1f}%" if epss else "EPSS 0%"
    if kev:
        exploit_detail += " + CISA KEV"
    if labelled:
        labels = {
            'severity': gettext('Severity — %(severity)s', severity=enum_label(sev, 'severity')),
            'exploitability': gettext('Exploitability'),
            'criticality': gettext('Business Criticality — %(level)s', level=enum_label(crit, 'criticality')),
            'data_classification': gettext('Data Classification — %(level)s',
                                           level=enum_label(data_class, 'data_classification')),
            'compliance': gettext('Compliance Scope'),
            'environment': gettext('Environment Tier'),
            'has_auth': gettext('Handles Auth'),
            'external_audience': gettext('External Audience'),
            'internet_accessible': gettext('Internet Accessible'),
        }
        if severity_detail is None:
            severity_detail = labels['severity']
        if epss_source == 'vuln_intel':
            exploit_detail = gettext('%(detail)s (vuln intel lookup)', detail=exploit_detail)
    else:
        labels = {}

    raw_components = [
        ('severity', severity_score, 100, weights.get('severity', 25), severity_detail),
        ('exploitability', exploit_score, 100, weights.get('exploitability', 20), exploit_detail),
        ('criticality', criticality_score, 100, weights.get('criticality', 12), None),
        ('data_classification', data_class_score, 100, weights.get('data_classification', 10), None),
        ('compliance', compliance_score, 100, weights.get('compliance', 8), None),
        ('environment', environment_score, 100, weights.get('environment', 2), None),
        ('has_auth', has_auth_score, 100, weights.get('has_auth', 5), None),
        ('external_audience', ext_score, 100, weights.get('external_audience', 3), None),
        ('internet_accessible', net_score, 100, weights.get('internet_accessible', 15), None),
    ]

    # Every raw_score above is 0-100 (severity included, as of the scale fix
    # below) and weights sum to 100, so sum(raw*weight/100) is naturally
    # bounded to 0-100 regardless of how the weight is distributed across
    # factors — unlike the old scheme, where severity alone ran 0-1000 and
    # the real achievable ceiling was 9*severity_weight+100 (e.g. only ~325
    # under this engine's own default weights), while risk_thresholds were
    # calibrated against a fictional 0-1150 scale that was never actually
    # reachable — 'needs_action'/'urgent' required a severity weight above
    # 44%/78% respectively, impossible under any weight set that also gives
    # real weight to the other 8 factors. Multiplying by 10 here gives a
    # genuinely-reachable 0-1000 scale: a finding maxed out on every factor
    # now actually displays 1000, not a number nowhere near the shown ceiling.
    components = []
    raw_total = 0.0
    for key, raw, raw_max, weight, detail in raw_components:
        contribution = raw * weight / 100 * 10
        raw_total += contribution
        components.append({
            'key': key,
            'label': labels.get(key),
            'detail': detail,
            'raw_score': raw,
            'raw_max': raw_max,
            'weight_pct': weight,
            'contribution': round(contribution, 1),
        })

    total = min(1000, int(raw_total))
    return total, components


def forces_urgent(finding) -> bool:
    """MAL-01: a malicious package finding is urgent whatever its score, like a KEV-listed CVE. Read from the finding
    (an object or a dict) at every place that writes `risk_level`."""
    kind = finding.get('derived_kind') if isinstance(finding, dict) else getattr(finding, 'derived_kind', None)
    return kind in ('malicious_package', 'malicious_package_withdrawn')


def compute_risk_level(priority: int, engine: NativePrioritizationEngine, kev_listed: bool = False) -> str:
    # A CVE CISA has confirmed is being actively exploited in the wild is
    # 'urgent' unconditionally — regardless of severity, business context,
    # or the computed numeric score. This is a hard override of the
    # categorical classification only; the numeric `priority` score itself
    # still reflects the full weighted calculation (including the existing
    # +50 KEV bonus inside _exploit_score()) and stays useful for
    # sorting/display.
    if kev_listed:
        return 'urgent'
    if not engine:
        return 'low'
    t = engine.risk_thresholds or DEFAULT_RISK_THRESHOLDS
    if priority >= t.get('urgent', DEFAULT_RISK_THRESHOLDS['urgent']):             return 'urgent'
    if priority >= t.get('needs_action', DEFAULT_RISK_THRESHOLDS['needs_action']): return 'needs_action'
    if priority >= t.get('medium', DEFAULT_RISK_THRESHOLDS['medium']):             return 'medium'
    return 'low'


def effective_scoring_policy(engine) -> dict:
    """The thresholds and weights this engine ACTUALLY scores with, merged over
    the defaults exactly the way compute_risk_level()/compute_priority_breakdown()
    merge them internally.

    Exists for the UI: the developer guidance modals on the project and finding
    pages explain "Urgent starts at N" and "internet exposure is worth M% of the
    score". Hardcoding the defaults there makes the guide lie the moment an admin
    edits an engine, so the guide reads its numbers from here instead — the same
    source the score itself comes from.

    Returns {'thresholds': {...}, 'weights': {...}}; the plain defaults when
    there is no engine, since a product with no engine scores 0 / 'low' anyway.
    """
    thresholds = dict(DEFAULT_RISK_THRESHOLDS)
    weights = dict(DEFAULT_WEIGHTS)
    if engine is not None:
        for source, target in ((getattr(engine, 'risk_thresholds', None), thresholds),
                               (getattr(engine, 'weights', None), weights)):
            if not source:
                continue
            for key, value in source.items():
                if key in target:
                    try:
                        target[key] = int(value)
                    except (TypeError, ValueError):
                        pass
    return {'thresholds': thresholds, 'weights': weights}


def validate_risk_thresholds(thresholds: dict):
    """Returns an error message string if invalid, else None. Mirrors the
    existing weight-sum-must-equal-100 validation already enforced in
    routes/config.py — thresholds must be strictly descending and in range,
    or compute_risk_level's cascading >= comparisons silently misbehave."""
    if not thresholds:
        return None
    try:
        u = int(thresholds.get('urgent', DEFAULT_RISK_THRESHOLDS['urgent']))
        n = int(thresholds.get('needs_action', DEFAULT_RISK_THRESHOLDS['needs_action']))
        m = int(thresholds.get('medium', DEFAULT_RISK_THRESHOLDS['medium']))
    except (TypeError, ValueError):
        return gettext('Risk thresholds must be whole numbers.')
    for level, val in (('urgent', u), ('needs_action', n), ('medium', m)):
        if not (0 <= val <= 1000):
            return gettext('%(level)s threshold must be between 0 and 1000.', level=enum_label(level, 'risk_level'))
    if not (u > n > m):
        return gettext('Thresholds must be strictly descending: %(urgent)s > %(needs_action)s > %(medium)s.',
                       urgent=enum_label('urgent', 'risk_level'), needs_action=enum_label('needs_action', 'risk_level'),
                       medium=enum_label('medium', 'risk_level'))
    return None


# ---------------------------------------------------------------------------
# Recompute — single source of truth for writing priority/risk_level, used
# by import, manual finding create/edit, and (Phase B2) recompute-on-change
# triggers, so every write path stays behaviorally identical.
# ---------------------------------------------------------------------------

def recompute_finding_priority(finding, product, session, vuln_intel_map=None, env_score=None, engine=None, sla_cache=None):
    """Compute and persist priority + risk_level for a finding, tightening
    its SLA deadline if the priority-adjusted one is stricter. Never raises.

    vuln_intel_map / env_score: see compute_priority_breakdown() — pass
    through when recomputing many findings for the same product in a loop.

    engine: same idea — get_engine_for_product() is a 1-3 query lookup keyed
    only on product.id, so it resolves to the same result for every finding
    in a same-product loop. Pass the already-resolved engine through instead
    of re-querying it per finding; left as None (looked up here, as before)
    for single-finding callers.

    sla_cache: see SLAService.get_priority_adjusted_sla_days's cache param —
    pass the same dict across many findings in a loop.

    Returns True when the score was computed and stamped, False when it failed.
    A failure deliberately leaves `intel_scored_at` untouched: the finding then
    reads as "scored against older intel than we now have", which blocks every
    automatic close/accept path (threat_intel_service.auto_action_blocker) until
    a successful rescore. A scoring error must never quietly become a green
    light."""
    try:
        from services.sla_service import SLAService
        from services.threat_intel_service import resolve_intel
        from datetime import timedelta, date as date_

        if engine is None:
            svc = PriorityService(session=session)
            engine = svc.get_engine_for_product(product.id)

        # A licence is not a vulnerability, so it gets no priority score either —
        # FDI-00 Decision 7 shows the licence category in its place. Without this
        # a licence obligation competed with real vulnerabilities in the
        # priority-sorted list.
        from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
        if scan_class_from_tags(getattr(finding, 'tags', None)) == CLASS_LICENSE:
            return True

        # K2: the official score of the finding's CVE, read from the batch's map when it carries one, else one query.
        from services.effective_severity import authority_for_finding, effective_severity, sla_note_text
        authority = authority_for_finding(session, finding, vuln_intel_map=vuln_intel_map)
        score = compute_priority(finding, product, engine, vuln_intel_map=vuln_intel_map, env_score=env_score,
                                 authority=authority)
        # Same resolved intel compute_priority() used internally — reused here
        # rather than re-derived, so the 'urgent' override, the numeric score
        # and the freshness stamp can never disagree with each other.
        intel = resolve_intel(finding, vuln_intel_map=vuln_intel_map, session=session)
        level = compute_risk_level(score, engine, kev_listed=intel.kev or forces_urgent(finding))
        finding.priority = score
        finding.risk_level = level
        finding.intel_scored_at = _scored_now()

        # A licence finding is not a vulnerability and carries no remediation
        # deadline (FDI-00 Decision 7). This is the SECOND place an SLA is
        # written — the priority-adjusted tightening below — and gating only the
        # import path still left licences on the SLA dashboard.
        #
        # "Not a licence", not "is a vulnerability": the first version tested
        # equality with CLASS_VULNERABILITY and therefore also skipped SECRET and
        # misconfiguration findings, which do carry deadlines (FDI-R7).
        from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
        if (level and engine and finding.severity
                and scan_class_from_tags(getattr(finding, 'tags', None)) != CLASS_LICENSE):
            # K2: the SLA policy is read for the higher of the scanner's severity and the official rating; the finding's
            # own severity stays the scanner's. This path only ever tightens a stored deadline, and when it does so
            # because of the official score it says so on the finding's timeline.
            sla_severity, _source = effective_severity(finding, authority=authority)
            adjusted_days = SLAService.get_priority_adjusted_sla_days(
                sla_severity, product.id, level, engine.id, session=session, cache=sla_cache
            )
            if adjusted_days is not None:
                new_expiry = (finding.sla_start_date or finding.date or date_.today()) + timedelta(days=adjusted_days)
                if finding.sla_expiration_date is None or new_expiry < finding.sla_expiration_date:
                    old_expiry = finding.sla_expiration_date
                    finding.sla_expiration_date = new_expiry
                    scanner_days = (SLAService.get_priority_adjusted_sla_days(
                        finding.severity, product.id, level, engine.id, session=session, cache=sla_cache)
                        if sla_severity != finding.severity else None)
                    scanner_expiry = ((finding.sla_start_date or finding.date or date_.today())
                                      + timedelta(days=scanner_days)) if scanner_days is not None else None
                    # Said only when the official score made the difference: the scanner's severity alone would not
                    # have moved the deadline this far.
                    if sla_severity != finding.severity and (scanner_expiry is None or new_expiry < scanner_expiry):
                        from models.native import NativeNote
                        session.add(NativeNote(finding=finding,
                                               entry=sla_note_text(finding, authority, old_expiry, new_expiry)))
        return True
    except Exception:
        logger.exception(f"Failed to recompute priority for finding #{getattr(finding, 'id', '?')}")
        return False


def recompute_findings_for_product(product_id, session=None, batch_size=500):
    """Bulk recompute every finding belonging to a product — used when a
    product's business context or its assigned prioritization engine
    changes, so stored priority/risk_level don't go stale.
    Uses keyset batching with session.expunge to keep RAM bounded for large products.
    Returns the number of findings recomputed."""
    from models import db as _db
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeEngagement, NativeProject
    session = session or _db.session

    product = session.get(NativeProject, product_id)
    if not product:
        return 0

    # Same product for every finding in this loop, so these are
    # resolved once instead of once per finding.
    env_score = _env_score(product)
    engine = PriorityService(session=session).get_engine_for_product(product.id)
    sla_cache = {}

    count = 0
    last_id = 0

    while True:
        # Keyset batching: id > last_id ordered by id.asc()
        # NativeEnvironment.product_id alone: production check 2026-10-17, 0 of 143 environments with an engagement
        # differ from it (tests/test_engagement_or_cleanup.py).
        batch = (
            session.query(NativeFinding)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(
                NativeEnvironment.product_id == product_id,
                NativeFinding.id > last_id
            )
            .order_by(NativeFinding.id.asc())
            .limit(batch_size)
            .all()
        )

        if not batch:
            break

        vuln_intel_map = bulk_lookup_vuln_intel(effective_cve(f) for f in batch)

        for finding in batch:
            recompute_finding_priority(
                finding, product, session,
                vuln_intel_map=vuln_intel_map,
                env_score=env_score,
                engine=engine,
                sla_cache=sla_cache
            )
            count += 1
            last_id = finding.id

        session.flush()
        # Expunge processed batch to prevent memory bloating on large finding sets
        for f in batch:
            session.expunge(f)

    session.commit()
    logger.info(f"Recomputed priority for {count} finding(s) in product #{product_id}.")
    return count


def backfill_all_null_priorities(session=None, batch_size=2000):
    """
    Computes priority and risk_level for all NativeFindings where priority is NULL.
    Uses SQL JOINs to fetch product_id upfront, avoiding lazy-load ORM queries.
    Batched in chunks of batch_size with session.expunge_all() for low RAM & high speed.
    """
    from models import db as _db
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeEngagement, NativeProject
    session = session or _db.session

    priority_service = PriorityService(session=session)
    total_null = session.query(NativeFinding.id).filter(NativeFinding.priority.is_(None)).count()

    if total_null == 0:
        logger.info("No findings with NULL priority to backfill.")
        return 0

    logger.info(f"Backfilling priority and risk_level for {total_null} finding(s) in batches of {batch_size}...")

    total_processed = 0

    while True:
        # Single JOIN query to fetch finding + product_id without lazy loading.
        # NativeEnvironment.product_id is the direct, always-populated FK
        # post-merge (migration 061) -- selecting it straight off
        # NativeEnvironment avoids the old inner join through NativeEngagement,
        # which would silently skip any environment created after the merge
        # (those no longer get a legacy engagement row, see import_service.py).
        batch_rows = (
            session.query(
                NativeFinding,
                NativeEnvironment.product_id
            )
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(NativeFinding.priority.is_(None))
            .order_by(NativeFinding.id.asc())
            .limit(batch_size)
            .all()
        )

        if not batch_rows:
            # Fallback check for any orphaned findings without test/env/project
            orphaned = session.query(NativeFinding).filter(NativeFinding.priority.is_(None)).order_by(NativeFinding.id.asc()).limit(batch_size).all()
            if not orphaned:
                break
            batch_rows = [(f, None) for f in orphaned]

        product_cache = {}
        engine_cache = {}
        default_engine = priority_service.get_engine_for_product(None)

        # Built once for the whole batch (not per finding) — same N+1
        # rationale as recompute_findings_for_product's vuln_intel_map, and
        # lets the KEV risk_level override below reuse the exact same
        # resolved kev_listed value instead of a second per-finding lookup.
        vuln_intel_map = bulk_lookup_vuln_intel(effective_cve(f) for f, _pid in batch_rows)

        try:
            for finding, product_id in batch_rows:
                product = None
                engine = default_engine

                if product_id:
                    if product_id not in product_cache:
                        product_cache[product_id] = session.get(NativeProject, product_id)
                        engine_cache[product_id] = priority_service.get_engine_for_product(product_id) or default_engine

                    product = product_cache.get(product_id)
                    engine = engine_cache.get(product_id) or default_engine

                score = compute_priority(finding, product, engine, vuln_intel_map=vuln_intel_map)
                _, kev_listed, _ = _resolve_epss_kev(finding, vuln_intel_map)
                level = compute_risk_level(score, engine, kev_listed=kev_listed or forces_urgent(finding))

                finding.priority = score
                finding.risk_level = level
                finding.intel_scored_at = _scored_now()
                total_processed += 1

            session.commit()
        except Exception as e:
            session.rollback()
            logger.error(f"Error backfilling batch of findings: {e}")
            raise
        finally:
            session.expunge_all()

    logger.info(f"Successfully backfilled priority for {total_processed} finding(s).")
    return total_processed


# ---------------------------------------------------------------------------
# Factor helpers
# ---------------------------------------------------------------------------

def _scored_now():
    """Naive-UTC stamp for `intel_scored_at`, matching how the rest of the
    local schema stores datetimes (naive UTC)."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _lookup_vuln_intel(cve: str):
    """Read-only lookup against the optional EPSS/KEV enrichment table.
    Returns None (never raises) if the table is empty/unconfigured or the
    CVE isn't present — callers must treat that as 'no data', not an error."""
    try:
        from models.native import NativeVulnIntel
        return db.session.query(NativeVulnIntel).filter_by(cve=cve).first()
    except Exception:
        return None


def bulk_lookup_vuln_intel(cves, with_authority=True) -> dict:
    """Same lookup as _lookup_vuln_intel(), batched — one query for every CVE
    in `cves` instead of one query per finding. Pass the result as
    compute_priority(_breakdown)'s vuln_intel_map when scoring many findings
    for the same product in a loop.

    with_authority (FREV-01 part 4): also read, in ONE more query, the authoritative primary score of those CVEs
    (`cve_record_service.load_authoritative_primaries`) into `result.authority`, which scoring uses to apply the
    official score (`compute_priority_breakdown`, `recompute_finding_priority`). A page that only shows intel
    (a findings list) passes False. A failed read leaves `authority` empty: scoring then falls back to the scanner's
    severity, which is what it did before the rule existed."""
    from services.threat_intel_service import _IntelMap

    result = _IntelMap()
    cves = {c for c in cves if c}
    if not cves:
        return result
    try:
        from models.native import NativeVulnIntel
        rows = db.session.query(NativeVulnIntel).filter(NativeVulnIntel.cve.in_(cves)).all()
        result.update({r.cve: r for r in rows})
    except Exception:
        # An empty dict used to be returned here, which every consumer read as
        # "none of these CVEs have intel" — so a batch scored during an outage
        # silently lost KEV for all of it. The map now carries the failure so
        # the shared policy gate refuses automatic closure on these findings.
        logger.warning("Bulk vuln intel lookup failed for %d CVE(s)", len(cves), exc_info=True)
        result.failed = True
    if with_authority:
        result.authority = {}
        try:
            from services.cve_record_service import load_authoritative_primaries
            with db.session.begin_nested():
                result.authority = load_authoritative_primaries(db.session, cves)
        except Exception:
            logger.warning("Bulk authoritative score lookup failed for %d CVE(s); scoring uses the scanner's severity",
                           len(cves), exc_info=True)
    return result


def _resolve_epss_kev(finding, vuln_intel_map=None):
    """Effective (epss_score, kev_listed, source) for `finding`.

    Thin wrapper over threat_intel_service.resolve_intel(), which is the single
    place that decides how a finding's own (import-time, stale-able) columns and
    the live NativeVulnIntel row combine. Kept as a 3-tuple because every
    scoring call site here reads it that way; `source` is the legacy single
    label, per-field provenance is on the ResolvedIntel object itself.

    The behaviour this replaced consulted the live table only when BOTH of the
    finding's own fields were falsy, so any finding that arrived with a non-zero
    EPSS could never see a later KEV listing — the exact masking this function
    now exists to prevent.
    """
    from services.threat_intel_service import resolve_intel
    resolved = resolve_intel(finding, vuln_intel_map=vuln_intel_map)
    return resolved.epss, resolved.kev, resolved.source


def _exploit_score(epss_score: float, kev_listed: bool) -> float:
    """0–100. EPSS probability × 100, plus +50 bonus if in CISA KEV."""
    score = (epss_score or 0.0) * 100
    if kev_listed:
        score += 50
    return min(100.0, score)


def _compliance_score(product) -> int:
    """20 points per active compliance framework, capped at 100."""
    if not product:
        return 0
        
    if hasattr(product, 'get_effective_risk_context'):
        scope = product.get_effective_risk_context().get('compliance_scope')
    elif isinstance(product, dict):
        scope = product.get('compliance_scope')
    else:
        scope = getattr(product, 'compliance_scope', None)
        
    if not scope:
        return 0

    # normalize_compliance_scope also handles the string form (SQLite may
    # deserialise a JSON column as str) and the legacy 'pci_dss' spelling.
    return min(100, len(normalize_compliance_scope(scope)) * 20)


def _env_score(product) -> int:
    """
    Auto-detect the highest-risk environment for this product by matching
    NativeEnvironment.name against keyword tiers.
    Falls back to 50 (unknown) if no environment names match any tier.
    """
    if not product:
        return 50
        
    def _get(obj, key, default=None):
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)
        
    p_id = _get(product, 'id')
    if not p_id:
        return 50
        
    try:
        # NativeEnvironment.product_id is the direct, always-populated FK
        # post-merge (migration 061); an inner join through the legacy
        # .project_id -> NativeEngagement would silently miss every environment
        # created after the merge (see import_service.py).
        # NativeEnvironment.product_id alone: production check 2026-10-17, 0 of 143 environments with an engagement
        # differ from it (tests/test_engagement_or_cleanup.py).
        envs = (
            db.session.query(NativeEnvironment)
            .filter(NativeEnvironment.product_id == p_id)
            .all()
        )
        if not envs:
            return 50
        best = 0
        for env in envs:
            name = (env.name or '').lower()
            for keywords, score in ENV_KEYWORDS:
                if any(k in name for k in keywords):
                    best = max(best, score)
        return best if best > 0 else 50
    except Exception:
        return 50
