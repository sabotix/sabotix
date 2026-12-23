"""
Single source of truth for a finding's effective EPSS/KEV, and the policy gate
every automatic destructive action shares.

Why this module exists
----------------------
`NativeFinding.epss_score` / `.kev_listed` are written opportunistically at
import time and go stale the moment CISA publishes a new KEV catalog or FIRST
publishes new EPSS scores. `NativeVulnIntel` is the live, CVE-keyed table those
ingests write to. Before this module, resolution ran only when *both* of the
finding's own fields were falsy, so a finding imported with `epss_score=0.1,
kev_listed=False` never consulted the live table at all — a CVE that later
entered the KEV catalog stayed non-urgent forever, and every automatic
closing path built on `risk_level` inherited that blindness.

The rules here:

* An existing `NativeVulnIntel` row is **authoritative, field by field**. A live
  `epss_score` of `0.0` and a live `kev_listed` of `False` are answers, not
  missing data — they can lower a finding as well as raise it.
* EPSS comes from the live row only. `NativeFinding.epss_score` is the EPSS
  the CVE had when the finding was **first found** (FDI-10): written once at
  creation, never refreshed, and never a stand-in for today's value. It is
  exposed as `epss_first_found`. With no live EPSS the answer is SOURCE_NONE.
* KEV keeps the older rule: only where no live row exists does the finding's
  own `kev_listed` apply, labelled SOURCE_FINDING. It can only ever add a KEV
  block, and no import path writes it.
* A finding with no CVE has no intel; that is not an error.
"""
import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# Provenance of a single resolved value.
SOURCE_INTEL = 'vuln_intel'    # the live NativeVulnIntel row
SOURCE_FINDING = 'finding'     # the finding's own (import-time, stale-able) column
SOURCE_NONE = 'none'           # nothing anywhere; treat as absent, not as zero

_UNSET = object()


@dataclass(frozen=True)
class ResolvedIntel:
    """Effective threat intel for one finding, with per-field provenance."""
    epss: float
    kev: bool
    epss_source: str
    kev_source: str
    has_intel_row: bool
    intel_updated_at: object = None
    # CISA's own "dateAdded" for this CVE, straight off the same row that gave
    # us `kev`. Exposed because a decision taken *before* a CVE entered the
    # catalog is a different situation from one taken after, and only the date
    # can tell them apart (FDI-06). Reading it costs nothing: the row is
    # already loaded.
    kev_date_added: object = None
    # CISA's federal remediation deadline and its ransomware-use flag
    # ('Known' / 'Unknown', kept as CISA's own string), from the same row. The
    # finding page's Threat block (FDI-09) names both; neither costs a query.
    kev_due_date: object = None
    kev_ransomware_use: object = None
    # True when the live table could not be consulted at all. Distinct from
    # has_intel_row=False, which means "asked, and there is genuinely no row".
    # Rendering can tolerate the difference; a destructive automatic action
    # cannot, so auto_action_blocker() refuses on it.
    lookup_failed: bool = False
    # EPSS when this finding was first found (FDI-10): the finding's own
    # `epss_score` column, written once at creation. History, never the
    # current value — None for findings created before FDI-10 or whose CVE had
    # no live EPSS then.
    epss_first_found: float | None = None

    @property
    def source(self):
        """Coarse legacy label ('vuln_intel' | 'finding') for the older 3-tuple
        callers, which only ever distinguished "live table" from "not the live
        table". Per-field provenance — including SOURCE_NONE for "nothing
        anywhere", which this label deliberately does not surface — is on
        `epss_source` / `kev_source`."""
        return SOURCE_INTEL if self.has_intel_row else SOURCE_FINDING


def _get(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


class _IntelMap(dict):
    """A bulk lookup result that remembers whether the query actually ran.

    ``bulk_lookup_vuln_intel`` returns a plain ``{}`` when its query fails,
    which is indistinguishable from "none of these CVEs have a row" — so every
    finding in a batch scored during an outage looked like a finding with no
    live intel. Callers that build the map from a real query can mark it
    ``failed`` so the same refusal applies as in the single-lookup path.
    """

    failed = False
    #: FREV-01 part 4: {CVE: Authority} of the batch's CVEs when `bulk_lookup_vuln_intel(..., with_authority=True)` read
    #: them (a CVE without an authoritative score is simply absent); None when nobody asked, so a consumer reads it as
    #: "not loaded", never as "none have one".
    authority = None


def _lookup_intel_row(cve, vuln_intel_map=None, session=None):
    """(row_or_None, lookup_failed) for `cve`.

    `vuln_intel_map` (from priority_service.bulk_lookup_vuln_intel) is treated
    as complete for the CVEs it was built from: a miss there means "no row",
    not "look it up again", which is what keeps bulk scoring at one query. A map
    flagged as failed is not complete, and says so.

    The failure is reported rather than swallowed. It used to collapse into
    None, so "the intel table is unreachable" and "this CVE has no intel" were
    the same answer — and a legacy finding with kev_listed=False, risk_level
    'low' sailed through the automatic-closure gate during an outage, which is
    the exact opposite of fail-closed.
    """
    if not cve:
        return None, False
    if vuln_intel_map is not None:
        return vuln_intel_map.get(cve), bool(getattr(vuln_intel_map, 'failed', False))
    try:
        from models.native import NativeVulnIntel
        if session is not None:
            return session.get(NativeVulnIntel, cve), False
        from models import db
        return db.session.get(NativeVulnIntel, cve), False
    except Exception:
        logger.warning("threat_intel: vuln intel lookup failed for %s", cve, exc_info=True)
        return None, True


def resolve_intel(finding, vuln_intel_map=None, session=None) -> ResolvedIntel:
    """Effective (epss, kev) for `finding`, with provenance.

    Keyed on the finding's effective CVE (ADV-12): the scanner's `cve`, or the CVE resolved from its GHSA id. A
    `vuln_intel_map` must be built from the same key (`advisory_identity.effective_cve`), since a miss there reads as
    "no intel row".
    """
    from services.advisory_identity import effective_cve
    cve = effective_cve(finding)
    own_epss = _get(finding, 'epss_score')
    own_kev = _get(finding, 'kev_listed')

    intel, lookup_failed = _lookup_intel_row(cve, vuln_intel_map=vuln_intel_map, session=session)

    first_found = float(own_epss) if own_epss is not None else None

    if intel is not None:
        # EPSS only from the live row; a NULL there is "no EPSS", not a cue to
        # read the finding's first-found value (FDI-10). kev_listed is NOT
        # NULL, so the live table always has an answer for it.
        if intel.epss_score is not None:
            epss, epss_source = float(intel.epss_score), SOURCE_INTEL
        else:
            epss, epss_source = 0.0, SOURCE_NONE
        return ResolvedIntel(
            epss=epss,
            kev=bool(intel.kev_listed),
            epss_source=epss_source,
            kev_source=SOURCE_INTEL,
            has_intel_row=True,
            intel_updated_at=getattr(intel, 'updated_at', None),
            kev_date_added=getattr(intel, 'kev_date_added', None),
            kev_due_date=getattr(intel, 'kev_due_date', None),
            kev_ransomware_use=getattr(intel, 'kev_ransomware_use', None),
            lookup_failed=False,
            epss_first_found=first_found,
        )

    # No live row: no EPSS at all, and KEV falls back to the finding's own
    # column with its provenance explicit.
    return ResolvedIntel(
        epss=0.0,
        kev=bool(own_kev),
        epss_source=SOURCE_NONE,
        kev_source=SOURCE_FINDING if own_kev is not None else SOURCE_NONE,
        has_intel_row=False,
        intel_updated_at=None,
        lookup_failed=lookup_failed,
        epss_first_found=first_found,
    )


def first_found_epss(cve, vuln_intel_map):
    """The EPSS to anchor on a finding being created now, or None (FDI-10).

    Read from the import's bulk lookup — never a query of its own. A failed
    lookup, a CVE with no row and a row with no EPSS all anchor nothing: an
    unknown value is not recorded as a value.
    """
    if not cve or vuln_intel_map is None or getattr(vuln_intel_map, 'failed', False):
        return None
    row = vuln_intel_map.get(cve)
    if row is None or row.epss_score is None:
        return None
    return float(row.epss_score)


# ---------------------------------------------------------------------------
# Shared policy gate for automatic destructive actions
# ---------------------------------------------------------------------------

# Reason codes, so callers can branch/report without matching on prose.
BLOCK_KEV = 'kev_listed'
BLOCK_URGENT = 'urgent'
BLOCK_UNSCORED = 'unscored'
BLOCK_STALE_SCORE = 'stale_score'
BLOCK_INTEL_UNAVAILABLE = 'intel_unavailable'
#: A person verified the finding (`NativeFinding.verified` with `verified_source` human). Not a threat intel reason:
#: `auto_action_blocker` and `kev_or_urgent_blocker` never return it (a site that compares their answer with
#: `BLOCK_KEV`/`BLOCK_URGENT` is unaffected), and an automatic close asks `verified_blocker` itself. The value is the
#: one Inventory Watch has stored in its close-held events since SBOM-01.
BLOCK_VERIFIED = 'verified_by_person'


def verified_blocker(finding):
    """`BLOCK_VERIFIED` when a person verified `finding` (`verified` and `verified_source` human), else None.

    Import, CI, scanner and legacy verifications are not a person's statement and do not hold a close
    (AUTOCLOSE-VERIFIED-01). Reads stored columns only: no query, no intel lookup. A display or a ranking does not ask it.
    """
    from services.verification_service import SOURCE_HUMAN
    if finding is not None and bool(_get(finding, 'verified')) and _get(finding, 'verified_source') == SOURCE_HUMAN:
        return BLOCK_VERIFIED
    return None


def auto_action_blocker(finding, session=None, vuln_intel_map=None, intel=None):
    """Why an automatic close/accept must not touch `finding`, or None if it may.

    Every automatic path that can silence a finding without a human — the
    Auto-Risk-Acceptance rule engine, No-Fix-Available auto-RA, AI auto-applied
    false positives — asks this one question, so they cannot drift apart or
    disagree about what "urgent" means.

    Fail-closed by construction:

    * live KEV blocks, whatever the finding's own stale column says;
    * a stored `risk_level` of 'urgent' blocks;
    * an unscored finding blocks — absence of a score is not evidence of low
      risk, and silently reading it as 'low' is how an unprioritised critical
      gets auto-closed;
    * an intel lookup that FAILED blocks — "we could not ask" is not "there is
      nothing to know", and an unreachable intel table used to read exactly
      like a CVE with no advisory;
    * a score computed *before* the current intel row was last updated blocks,
      because that score cannot have taken the current EPSS/KEV into account.
      This is also what makes a failed rescore safe: the failure leaves
      `intel_scored_at` behind, so the finding stays blocked and visible
      instead of being closed on a stale number.
    """
    if finding is None:
        return 'finding_missing'

    if intel is None:
        intel = resolve_intel(finding, vuln_intel_map=vuln_intel_map, session=session)

    blocker = kev_or_urgent_blocker(finding, intel=intel)
    if blocker:
        return blocker

    level = (_get(finding, 'risk_level') or '').strip().lower()
    if not level:
        return BLOCK_UNSCORED

    if is_score_stale(finding, intel):
        return BLOCK_STALE_SCORE

    return None


def kev_or_urgent_blocker(finding, session=None, vuln_intel_map=None, intel=None):
    """The part of `auto_action_blocker` no automatic close may ever skip: KEV and urgent.

    `auto_action_blocker` asks it first, so there is one rule for what KEV and urgent mean. A path whose evidence does
    not rest on the finding's score asks only this: the advisory content check (ADV-13) closes a finding because its
    artifact carries none of the advisory package's code, which an unscored or stale-scored finding's artifact does no
    more than a scored one's (ADV-06 decision, 2026-09-29, item 4).

    A failed intel lookup still blocks here: it is not a scoring question, it is not knowing whether the CVE is KEV.

    MAL-01: a malicious package finding (`derived_kind` `malicious_package`, withdrawn or not) is urgent whatever its
    stored risk level says, so no automatic close or acceptance ever takes it.
    """
    if finding is None:
        return 'finding_missing'
    if (_get(finding, 'derived_kind') or '') in ('malicious_package', 'malicious_package_withdrawn'):
        return BLOCK_URGENT
    if intel is None:
        intel = resolve_intel(finding, vuln_intel_map=vuln_intel_map, session=session)
    # Checked before anything else: without a working lookup we do not know
    # whether this CVE is KEV, so no other signal here can be trusted either.
    if intel.lookup_failed:
        return BLOCK_INTEL_UNAVAILABLE
    if intel.kev:
        return BLOCK_KEV
    if (_get(finding, 'risk_level') or '').strip().lower() == 'urgent':
        return BLOCK_URGENT
    return None


def is_score_stale(finding, intel=None, session=None, vuln_intel_map=None):
    """True when the stored priority/risk_level predates the live intel row.

    Only meaningful when a live row exists — with no row there is no newer
    information the score could be missing.
    """
    if intel is None:
        intel = resolve_intel(finding, vuln_intel_map=vuln_intel_map, session=session)
    if not intel.has_intel_row or intel.intel_updated_at is None:
        return False
    scored_at = _get(finding, 'intel_scored_at')
    if scored_at is None:
        return True
    return _as_naive_utc(scored_at) < _as_naive_utc(intel.intel_updated_at)


def _as_naive_utc(value):
    """Local rows are stored naive; anything tz-aware is normalised to UTC
    before comparison so the two can never be compared across an offset."""
    from datetime import timezone
    if getattr(value, 'tzinfo', None) is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


# ---------------------------------------------------------------------------
# Telling an automatic acceptance apart from a human decision
# ---------------------------------------------------------------------------

# Values for NativeRiskAcceptance.origin. Written by whoever creates the row;
# NULL means a legacy row created before the column existed.
RA_ORIGIN_HUMAN = 'human'
RA_ORIGIN_AUTO_RULE = 'auto_rule'
RA_ORIGIN_NO_FIX = 'no_fix'
AUTOMATIC_RA_ORIGINS = (RA_ORIGIN_AUTO_RULE, RA_ORIGIN_NO_FIX)


def is_automatic_risk_acceptance(ra, session=None):
    """Whether this acceptance was produced by automation rather than a person.

    A machine-made acceptance may be retired by machine when the risk picture
    changes. A human decision may not — it gets escalated to its owner instead.
    So this answer decides whether automation may delete somebody's decision,
    and it must not be derivable from anything that person controls.

    It used to be a prefix match on `ra.name` — free text an owner edits in the
    UI. Titling your acceptance "Auto-Rule: accepted for Q3" handed the
    scheduler permission to revoke it, and renaming a real auto-RA took that
    permission away. (The match was also simply wrong for the no-fix path,
    whose rows are named "Auto: No Fix Available (...)" and never matched.)

    Evidence now, in order:

    * `origin`, written at creation by the code that created the row;
    * a NativeNoFixAutoRA link, which only the no-fix automation writes.

    Anything else — including every row created before `origin` existed and
    could not be backfilled from durable evidence — is UNKNOWN, and unknown is
    not authority. Those acceptances get escalated to their owner rather than
    revoked by a machine.
    """
    if ra is None:
        return False

    origin = (getattr(ra, 'origin', None) or '').strip().lower()
    if origin:
        return origin in AUTOMATIC_RA_ORIGINS

    try:
        from models.native import NativeNoFixAutoRA
        if session is not None:
            linked = session.query(NativeNoFixAutoRA.id).filter(
                NativeNoFixAutoRA.risk_acceptance_id == ra.id).first()
            if linked is not None:
                return True
    except Exception:
        logger.debug("threat_intel: no-fix link lookup failed for RA #%s", getattr(ra, 'id', '?'),
                     exc_info=True)
    return False


# ---------------------------------------------------------------------------
# Reacting to intel that just changed under an existing acceptance
# ---------------------------------------------------------------------------

# An automatic revocation reconciles every finding in the bundle it retires, in
# one transaction. Past this size the reconciliation is no longer something to
# run inline during an intel ingest, so the acceptance is escalated instead of
# revoked — never revoked-and-half-reconciled.
MAX_REVOCATION_BUNDLE_SIZE = 500


def revoke_or_escalate_acceptances(session, finding, reason):
    """A finding just became KEV/urgent while it was risk-accepted. Decide what
    happens to each acceptance covering it.

    * **Automatic** acceptances (rule engine, no-fix) are retired immediately —
      the machine that made the call no longer stands behind it, and waiting for
      the next daily registry sweep would leave a known-exploited vulnerability
      silently accepted for up to a day.
    * **Human** acceptances are never revoked by this path. A person weighed
      this risk and owns the decision; the new intel is escalated to them
      through the audit trail (and the finding's timeline) instead, so the
      revocation stays a human act.

    Returns (revoked_ra_ids, escalated_ra_ids). Caller owns the commit.
    """
    from models.native import (NativeFinding, NativeRiskAcceptance,
                               NativeRiskAcceptanceFinding)
    from utils.audit import log_action, system_actor

    # AUDIT-09: staged in the caller's transaction (commit=False raises if the row cannot be built), so no
    # revocation or escalation is committed without its row. It used to be a hand-built AuditLog with no actor.
    actor = system_actor('Threat intel refresh', email='system@scheduler')

    revoked, escalated = [], []
    revoked_members = set()
    ras = (
        session.query(NativeRiskAcceptance)
        .join(NativeRiskAcceptanceFinding,
              NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
        .filter(NativeRiskAcceptanceFinding.finding_id == finding.id,
                NativeRiskAcceptance.status == 'approved')
        .all()
    )
    if not ras:
        return revoked, escalated

    for ra in ras:
        if is_automatic_risk_acceptance(ra, session=session):
            members = [row.finding_id for row in
                       session.query(NativeRiskAcceptanceFinding)
                       .filter(NativeRiskAcceptanceFinding.risk_acceptance_id == ra.id).all()]
            if len(members) > MAX_REVOCATION_BUNDLE_SIZE:
                # Revoking the container while only reconciling part of it is
                # what produced the bug this guards: findings left
                # risk_accepted under a bundle that is no longer approved.
                # Rather than run an unbounded reconciliation inside an ingest,
                # leave the acceptance standing and escalate it.
                escalated.append(ra.id)
                log_action(
                    'risk_acceptance_escalated_threat_intel', target_type='risk_acceptance', target_id=ra.id,
                    detail=(f"Automatic risk acceptance '{ra.name}' covers {len(members)} findings, "
                            f"above the {MAX_REVOCATION_BUNDLE_SIZE} this path reconciles in one "
                            f"transaction. NOT revoked; needs review for finding #{finding.id}: {reason}"),
                    actor=actor, session=session, commit=False)
                continue

            ra.status = 'rejected'
            ra.rejection_reason = reason
            revoked.append(ra.id)
            revoked_members.update(members)
            log_action(
                'auto_ra_revoked_threat_intel', target_type='risk_acceptance', target_id=ra.id,
                detail=(f"Automatic risk acceptance '{ra.name}' retired for finding "
                        f"#{finding.id}: {reason}"),
                actor=actor, session=session, commit=False)
        else:
            escalated.append(ra.id)
            log_action(
                'risk_acceptance_escalated_threat_intel', target_type='risk_acceptance', target_id=ra.id,
                detail=(f"Human risk acceptance '{ra.name}' covering finding #{finding.id} "
                        f"needs re-review: {reason}. The acceptance was NOT revoked "
                        f"automatically — a person owns this decision."),
                actor=actor, session=session, commit=False)

    if revoked:
        # Every member of a revoked bundle, not just the finding whose intel
        # changed. Rejecting the container silenced nothing for its other
        # findings: they stayed risk_accepted=True, active=False, covered by no
        # approved acceptance at all — closed, unowned and invisible.
        revoked_members.add(finding.id)
        for member_id in sorted(revoked_members):
            member = session.get(NativeFinding, member_id)
            if member is not None:
                _restore_finding_after_revocation(session, member, revoked)

        # The effective revision of a rejected bundle must not still read as the
        # decision in force.
        _reject_open_revisions(session, revoked, reason)

    return revoked, escalated


def _reject_open_revisions(session, revoked_ra_ids, reason):
    """Record the revocation on each bundle's revision history.

    The bundle row and its revision history are two readers of the same
    decision, and leaving revision N 'approved' under a revoked container makes
    effective_revision() report terms nobody stands behind any more. This used
    to fix that by overwriting revision N — flipping an approval somebody
    actually gave, with its actor, date and scope, to 'rejected' to express a
    later and different decision. Making two readers agree by destroying the
    older one is not agreement, it is data loss.

    The revocation is appended instead, and `effective_revision()` resolves what
    binds from it. Open requests are withdrawn rather than rejected: nobody
    rejected them.
    """
    try:
        from models.native import NativeRiskAcceptance
        from services.risk_approval_service import record_revocation
    except ImportError:
        return
    for ra_id in revoked_ra_ids:
        ra = session.get(NativeRiskAcceptance, ra_id)
        if ra is not None:
            record_revocation(session, ra, reason=reason)


def _restore_finding_after_revocation(session, finding, revoked_ra_ids):
    """Reopen the finding only if nothing else legitimately keeps it closed.

    Mirrors no_fix_auto_ra_service._restore_finding_after_auto_ra: another
    still-approved acceptance, or a mitigation/FP/duplicate/out-of-scope
    decision, all outrank this revocation. Revoking one automation's acceptance
    must never overwrite an unrelated closure.
    """
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding

    covered_elsewhere = (
        session.query(NativeRiskAcceptance.id)
        .join(NativeRiskAcceptanceFinding,
              NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
        .filter(NativeRiskAcceptanceFinding.finding_id == finding.id,
                NativeRiskAcceptance.status == 'approved',
                ~NativeRiskAcceptance.id.in_(revoked_ra_ids))
        .first() is not None
    )
    finding.risk_accepted = covered_elsewhere
    if covered_elsewhere:
        finding.active = False
        return False

    blocked = (finding.mitigated is not None or finding.false_p
               or finding.duplicate or finding.out_of_scope)
    finding.active = not blocked
    return not blocked
