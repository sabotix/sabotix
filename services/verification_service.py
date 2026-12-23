"""
services/verification_service.py — who verified a finding, against what, and when.

`NativeFinding.verified` was a bare boolean. It recorded that *somebody or
something* had confirmed the finding at *some point*, which is not enough to act
on:

- a CI pipeline's automated confirmation, an analyst's manual triage and a bulk
  import flag were indistinguishable, so "verified" could not be used as a
  human-review signal;
- there was no timestamp and no actor, so nothing could be audited;
- above all there was nothing recording *what* was verified. A verification made
  against one commit and one scan stayed silently true after the code and the
  scan had both been replaced. A finding could read "verified" on evidence that
  no longer existed.

An AI verdict is deliberately not a verification source. A model that says
"confirmed" has produced an assessment, not a verification, and
:func:`record_verification` refuses the value outright rather than leaving it to
each caller to remember. That separation is the whole point of the field.

Staleness is a property of the evidence, not a mistake by the verifier: it means
"this was true about something that has since changed", so it is surfaced for
re-review rather than silently clearing the flag.
"""
import hashlib
import logging
from datetime import datetime, timezone, date
from typing import Optional

logger = logging.getLogger(__name__)

#: A human triaged the finding by hand.
SOURCE_HUMAN = 'human'
#: An automated pipeline check confirmed it (exploitability probe, reachability).
SOURCE_CI = 'ci'
#: The scanner or importing tool asserted it at import time.
SOURCE_IMPORT = 'import'
#: Verified before provenance existed. Unknown actor, unknown evidence.
SOURCE_LEGACY = 'legacy'
#: The scanner itself confirmed this one finding (e.g. Trufflehog's live
#: `Verified` check of a credential). Per finding, unlike SOURCE_IMPORT's
#: blanket flag for a whole upload (IAV-00 K8).
SOURCE_SCANNER = 'scanner'

VERIFIED_SOURCES = (SOURCE_HUMAN, SOURCE_CI, SOURCE_IMPORT, SOURCE_LEGACY, SOURCE_SCANNER)

#: Sources that represent a person or a pipeline having actually checked. An AI
#: assessment is not here, and `record_verification` rejects it explicitly.
REJECTED_SOURCES = ('ai', 'ai_review', 'model', 'llm')

# Freshness verdicts.
FRESH = 'fresh'
STALE = 'stale'
UNKNOWN = 'unknown'
NOT_VERIFIED = 'not_verified'


class VerificationSourceError(ValueError):
    """A caller tried to verify a finding from a source that may not verify."""


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def evidence_fingerprint(finding) -> Optional[str]:
    """A stable digest of the evidence a verification would rest on.

    Covers the things that, if they change, mean the verification was made about
    something else: the scanned revision, the location, and the finding's dedup
    identity. Deliberately excludes mutable triage state (severity edits,
    notes) — re-titling a finding does not invalidate a verification.

    Returns None when there is not enough to fingerprint; callers must treat a
    missing fingerprint as unknown freshness, never as fresh.
    """
    from services.source_provenance import authoritative_observation

    test = getattr(finding, 'test', None)
    # The SAME authoritative observation the review reads its source from. Two
    # separate sort implementations could pick different scans, and a
    # fingerprint describing a different revision from the one under review is
    # worse than no fingerprint at all.
    latest = authoritative_observation(finding)
    observations = getattr(finding, 'observations', None) or []
    if latest is not None:
        # An authoritative scan that recorded no commit contributes an empty
        # commit, which is the honest answer and changes the fingerprint —
        # the evidence base really did change, so the verification is stale.
        commit = str(getattr(latest, 'commit_hash', '') or '').strip()
    elif observations:
        # Tur 8 R3/R4: observations exist but NONE is provably current (an
        # unknown/unordered run arrived last). The stream's current evidence
        # base is uncertain — falling back to the test's recorded commit would
        # flip a STALE verification back to FRESH on an unproven arrival, and
        # make the fingerprint disagree with the source ref the review reads.
        # Unknown freshness is the honest answer (never FRESH).
        return None
    else:
        commit = str(getattr(test, 'commit_hash', '') or '').strip()

    parts = [
        str(getattr(finding, 'id', '') or ''),
        commit or '',
        str(getattr(finding, 'hash_code', '') or ''),
        str(getattr(finding, 'file_path', '') or ''),
        str(getattr(finding, 'line', '') if getattr(finding, 'line', None) is not None else ''),
        str(getattr(finding, 'component_name', '') or ''),
        str(getattr(finding, 'component_version', '') or ''),
    ]
    if not any(parts[1:]):
        # Nothing but the id: no evidence to speak of.
        return None
    return hashlib.sha256('|'.join(parts).encode('utf-8')).hexdigest()


def record_verification(session, finding, *, source, actor_id=None, at=None, commit=False):
    """Mark `finding` verified and record who did it, when, and against what.

    `source` must be one of VERIFIED_SOURCES. Passing an AI-ish source raises
    VerificationSourceError: an AI verdict is an assessment, never a
    verification.
    """
    normalized = (source or '').strip().lower()
    if normalized in REJECTED_SOURCES:
        raise VerificationSourceError(
            f"'{source}' may not verify a finding: an AI assessment is not a verification. "
            "Record the AI verdict on the review instead."
        )
    if normalized not in VERIFIED_SOURCES:
        raise VerificationSourceError(
            f"Unknown verification source '{source}'; expected one of {', '.join(VERIFIED_SOURCES)}."
        )

    finding.verified = True
    finding.verified_source = normalized
    finding.verified_by_id = actor_id
    finding.verified_at = at or _now()
    finding.verified_evidence = evidence_fingerprint(finding)
    session.add(finding)
    # A stale-verification case raised about the OLD verification is describing
    # something that is no longer true. Leaving it open is noise in a queue
    # people are meant to trust.
    _supersede_stale_cases(session, finding)
    if commit:
        session.commit()
    return finding


def _supersede_stale_cases(session, finding):
    """Close any stale-verification case this re-verification has answered."""
    try:
        from services import review_case_service
        review_case_service.supersede_cases(
            session, finding.id, review_case_service.TYPE_STALE_VERIFICATION,
            reason='the finding was verified again against its current evidence')
    except Exception as exc:  # pragma: no cover - never break a verification
        logger.warning("Could not supersede stale-verification cases for finding #%s: %s",
                       getattr(finding, 'id', '?'), exc)


def clear_verification(session, finding, *, commit=False):
    """Un-verify a finding and drop the provenance along with it.

    The provenance describes a verification that no longer stands; keeping it
    would leave an actor and a timestamp attached to a false flag.
    """
    finding.verified = False
    finding.verified_source = None
    finding.verified_by_id = None
    finding.verified_at = None
    finding.verified_evidence = None
    session.add(finding)
    if commit:
        session.commit()
    return finding


def freshness(finding) -> str:
    """FRESH / STALE / UNKNOWN / NOT_VERIFIED for the finding's verification.

    Fail-closed: a verified finding with no recorded evidence is UNKNOWN, never
    FRESH. UNKNOWN and STALE both mean "do not treat this as a current
    verification"; they differ only in what to tell the reader.
    """
    if not getattr(finding, 'verified', False):
        return NOT_VERIFIED
    recorded = getattr(finding, 'verified_evidence', None)
    if not recorded:
        return UNKNOWN
    current = evidence_fingerprint(finding)
    if current is None:
        return UNKNOWN
    return FRESH if current == recorded else STALE


def is_current_verification(finding) -> bool:
    """True only for a verification that still describes the current evidence."""
    return freshness(finding) == FRESH


def verification_state(finding) -> dict:
    """Everything the UI and the API need to render the provenance honestly."""
    state = freshness(finding)
    verified_by = getattr(finding, 'verified_by', None)
    return {
        'verified': bool(getattr(finding, 'verified', False)),
        'source': getattr(finding, 'verified_source', None),
        'verified_at': getattr(finding, 'verified_at', None),
        'verified_by_id': getattr(finding, 'verified_by_id', None),
        'verified_by': _display_name(verified_by),
        'evidence': getattr(finding, 'verified_evidence', None),
        'current_evidence': evidence_fingerprint(finding),
        'freshness': state,
        'is_stale': state in (STALE, UNKNOWN),
        'label': _label(state, getattr(finding, 'verified_source', None)),
    }


def _display_name(user) -> Optional[str]:
    if user is None:
        return None
    first = (getattr(user, 'first_name', '') or '').strip()
    last = (getattr(user, 'last_name', '') or '').strip()
    full = f"{first} {last}".strip()
    return full or (getattr(user, 'username', None) or getattr(user, 'email', None))


def _label(state, source) -> str:
    if state == NOT_VERIFIED:
        return 'Not verified'
    if state == UNKNOWN:
        return 'Verified — provenance unknown'
    if state == STALE:
        return f"Verified ({source}) — evidence has changed since"
    return f"Verified ({source})"
