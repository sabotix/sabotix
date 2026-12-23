"""
services/source_provenance.py — which revision of the code was actually reviewed.

AI review resolved the source revision as::

    ref = finding.test.branch_tag or finding.test.commit_hash or 'HEAD'

A branch tag is a *moving pointer*. Preferring it over the commit hash means the
model reads whatever the branch happens to point at when the review runs, not
the code the scanner looked at. Between the scan and the review the branch can
have moved by an arbitrary number of commits: the reviewed line may have been
edited, moved or deleted, and the model is then asked whether a vulnerability at
line 42 is real while looking at somebody else's line 42.

When neither is recorded the old code silently fell back to ``HEAD``, which is
the same problem with no upper bound on the drift, and nothing downstream could
tell the three cases apart.

This module makes the revision an explicit, ordered decision with provenance
attached, so callers can say *what* they read and *how much* that is worth:

- ``commit`` — the immutable commit the scan recorded. Trustworthy.
- ``branch`` — a mutable branch tip; the scanned commit was never recorded.
- ``default`` — no revision recorded at all; the repository default branch.

Only ``commit`` is `immutable`, and only an immutable revision may support a
destructive automatic decision. The other two are still fine for advisory
review, as long as the prompt and the stored review say what was read.
"""
from dataclasses import dataclass
from datetime import datetime, date
from typing import Optional

KIND_COMMIT = 'commit'
KIND_BRANCH = 'branch'
KIND_DEFAULT = 'default'

# What the model was actually shown, which is a separate question from WHICH
# revision it came from. A scanner's SARIF report carries the few lines it
# matched on; that fragment is evidence of what the rule fired on, but it is
# not the file, and the surrounding code that would decide whether the finding
# is real was never fetched.
EVIDENCE_FILE = 'file'
EVIDENCE_SCAN_SNIPPET = 'scan_snippet'
EVIDENCE_NONE = 'none'
#: The path is not a file of the repository (AI-NONREPO-01): an image layer, a package cache. Nothing was fetched.
EVIDENCE_NOT_IN_REPOSITORY = 'not_in_repository'

DEFAULT_REF = 'HEAD'


@dataclass(frozen=True)
class SourceRef:
    """A revision to read source from, and how much it can be trusted."""

    ref: str
    kind: str
    #: True only for a revision that cannot move under us.
    immutable: bool
    #: Human-readable provenance, safe to put in a prompt or a review record.
    detail: str
    #: A commit an EARLIER scan recorded, when the current one recorded none.
    #: Historical provenance: worth showing, never current evidence.
    historical: Optional[str] = None

    @property
    def is_scanned_revision(self) -> bool:
        """Whether this is the revision the scan actually observed."""
        return self.kind == KIND_COMMIT


def run_ordering_key(build_id):
    """A run's position within a day, or None when it cannot be ordered.

    The ONE definition of "which run came first", shared by the import
    admissibility check and the observation ordering below. When those two had
    separate answers they disagreed: the import correctly rejected a late
    same-day run as older, and then the provenance resolver picked that same
    rejected run as the current one because it had arrived last.

    Only a plain integer counts. Comparing build numbers as text puts "9" after
    "10", and getting that backwards means treating an older run as current.
    """
    text = str(build_id or '').strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


#: The import's admissibility verdict, frozen on each observation row.
AUTHORITY_AUTHORITATIVE = 'authoritative'
AUTHORITY_UNORDERED = 'unordered'
AUTHORITY_UNKNOWN = 'unknown'
AUTHORITY_SUPERSEDED = 'superseded'

#: Verdicts that may speak for the finding's CURRENT state. Tur 8 (R3/R4)
#: quarantined `unordered`: a run whose order cannot be proven is not evidence
#: about the present — an arrival with no provable position may be older than
#: the accepted run, and calling it current would be exactly the error the
#: superseded/unknown verdicts guard against, just less detectable. `unknown`
#: never was eligible: there IS a declared position we cannot reconcile with.
#: What survives is the residual uncertainty principle: when the newest
#: observation is not provably current, NOBODY is provably current — the
#: earlier accepted run may have been superseded by the run we could not
#: place. `authoritative_observation` implements that rule.
#: None means the row predates the column (migration 087 backfills it); it was
#: written under the old contract where every observation was eligible, and
#: retroactively downgrading it would invent a verdict nobody recorded.
CURRENT_ELIGIBLE_AUTHORITIES = frozenset({AUTHORITY_AUTHORITATIVE})


def observation_authority(observation):
    """The recorded verdict for the run that produced this observation."""
    value = getattr(observation, 'run_authority', None)
    text = str(value).strip() if value is not None else ''
    return text or AUTHORITY_AUTHORITATIVE


def speaks_for_current_state(observation) -> bool:
    """Whether this observation may be read as the finding's current evidence.

    A run the import refused to place, or proved older, stays in the history as
    a record of what it saw. It is never the answer to "what is true now".
    """
    return observation_authority(observation) in CURRENT_ELIGIBLE_AUTHORITIES


def observation_order_key(observation):
    """Where one observation sits in scan order.

    Scan date first, then arrival and id. Run POSITION is deliberately absent:
    it is not a tiebreak here, it is the input to the import's admissibility
    verdict, which is already recorded on the row and applied before this
    ordering ever runs. An earlier version ranked a run that declares a position
    above one that declares nothing — a preference, not proof, and it let a run
    the import could not place outrank the run it had accepted.
    """
    return (
        getattr(observation, 'scan_date', None) or date.min,
        getattr(observation, 'observed_at', None) or datetime.min,
        getattr(observation, 'id', 0),
    )


def latest_observation(finding):
    """The most recent observation, whatever its authority. History, not truth."""
    observations = getattr(finding, 'observations', None)
    if not observations:
        return None
    try:
        return max(observations, key=observation_order_key)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return None


def authoritative_observation(finding):
    """The ONE observation that speaks for this finding's current state.

    The single selection point. `resolve_source_ref` and
    `verification_service.evidence_fingerprint` each used to sort the
    observations themselves, so the two could disagree about which scan was
    current — and a fingerprint that describes a different revision from the one
    the review reads is worse than no fingerprint.

    Tur 8 (R3/R4) matrix — the latest observation's verdict decides, because a
    run that cannot be ordered against the newest arrival cannot be certified
    current either:

    * latest ``authoritative`` (or a legacy NULL verdict) — it speaks for the
      present, whatever it recorded. A scan that recorded no commit is a fact
      about the current state, not a gap to paper over with an older scan's
      evidence.
    * latest ``superseded`` — the superseding run was proven newer and
      admitted; it speaks. This is the one case where an older observation is
      the answer, because the import PROVED which run replaced it.
    * latest ``unknown`` or ``unordered`` — nobody speaks. The newest arrival
      cannot be ordered, so even a previously accepted run may already have
      been superseded by it. The honest answer is None: the SHA is immutable,
      but calling it CURRENT evidence is the claim that fails.

    Returns None in every uncertain case. Callers must not substitute a
    superseded or unplaceable run's evidence for it.
    """
    observations = getattr(finding, 'observations', None)
    if not observations:
        return None
    try:
        latest = max(observations, key=observation_order_key)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return None
    authority = observation_authority(latest)
    if authority == AUTHORITY_AUTHORITATIVE:
        return latest
    if authority == AUTHORITY_SUPERSEDED:
        # The superseding run was proven newer and admitted as authoritative;
        # it is the current one by evidence, not by preference.
        superseding = [
            o for o in observations
            if observation_authority(o) == AUTHORITY_AUTHORITATIVE
        ]
        if not superseding:
            return None
        return max(superseding, key=observation_order_key)
    # unknown / unordered / anything unprovable: the stream's current state is
    # uncertain, and uncertain is not a licence to hand out an immutable
    # "current" revision.
    return None


def resolve_source_ref(finding) -> SourceRef:
    """Pick the revision to review `finding` against, immutable first.

    Never raises: a finding with no test, or a test with neither field, resolves
    to the default-branch ref flagged as mutable rather than blowing up a review.
    """
    test = getattr(finding, 'test', None)
    commit = None
    historical = None
    branch = _clean(getattr(test, 'branch_tag', None))

    observations = getattr(finding, 'observations', None) or []
    latest_obs = authoritative_observation(finding)
    if latest_obs is not None:
        commit = _clean(getattr(latest_obs, 'commit_hash', None))
        observed_test = getattr(latest_obs, 'test', None)
        if observed_test is not None:
            # The canonical finding retains its originating Test across
            # branches. Resolve even a missing branch from the current scan,
            # never silently substitute the originating branch's code.
            branch = _clean(getattr(observed_test, 'branch_tag', None))
    if not commit and observations:
        # Either the current scan recorded no commit, or every observation on
        # record comes from a run that cannot speak for the present (rejected as
        # older, or unplaceable against a peer that declares its position).
        # Another scan's commit is NOT a substitute: it describes code that may
        # be many commits behind, and labelling it "the exact revision this scan
        # observed" would be a plain false statement. Keep it as historical
        # provenance and fall through to a mutable ref.
        for older in sorted(observations, key=observation_order_key, reverse=True):
            candidate = _clean(getattr(older, 'commit_hash', None))
            if candidate:
                historical = candidate
                break
    elif not commit and test:
        commit = _clean(getattr(test, 'commit_hash', None))

    if commit:
        # A commit_hash is only immutable if it is not an arbitrary branch/tag name like 'main', 'master', 'HEAD'.
        # A valid git commit hash is typically a 7 to 64 character hexadecimal string.
        is_hex_sha = bool(len(commit) >= 7 and len(commit) <= 64 and all(c in '0123456789abcdefABCDEF' for c in commit))
        if is_hex_sha:
            return SourceRef(
                ref=commit,
                kind=KIND_COMMIT,
                immutable=True,
                detail=(f"commit {commit} — the exact revision this scan observed"
                        + (f" (branch {branch})" if branch else '')),
            )
        else:
            # Mutable ref placed in commit_hash field
            return SourceRef(
                ref=commit,
                kind=KIND_BRANCH,
                immutable=False,
                detail=(f"ref {commit} — recorded in commit field but not a valid commit SHA"),
            )
    historical_note = (f"; an earlier scan recorded commit {historical}, which is not "
                       "evidence about what was scanned this time" if historical else '')
    if branch:
        return SourceRef(
            ref=branch,
            kind=KIND_BRANCH,
            immutable=False,
            detail=(f"branch {branch} at its current tip — the scan did not record a "
                    "commit hash, so this may not be the code that was scanned"
                    + historical_note),
            historical=historical,
        )
    return SourceRef(
        ref=DEFAULT_REF,
        kind=KIND_DEFAULT,
        immutable=False,
        detail=("the repository default revision — the scan recorded neither a commit "
                "nor a branch, so the relationship to the scanned code is unknown"
                + historical_note),
        historical=historical,
    )


def describe_source_state(source_ref: SourceRef, retrieved: bool,
                         evidence: str = EVIDENCE_FILE) -> str:
    """One line for the prompt: what was read, and how much it is worth.

    `evidence` distinguishes the file from the scanner's own fragment. Saying
    "Source revision: <commit>" over a three-line SARIF snippet would tell the
    model it is looking at the file at that commit when it is looking at the
    lines the rule matched, with no imports, no caller and no sanitizer in
    view — the exact condition under which a confident "false positive" is
    worthless.
    """
    if evidence == EVIDENCE_NOT_IN_REPOSITORY:
        return ("SOURCE NOT IN THE REPOSITORY. The finding's path is not a file of the repository (it lies outside "
                "the checkout, for example in a container image layer or a package cache), so no source was "
                "fetched at any commit. Any code below is only the fragment the scanner recorded. Assess the "
                "finding from that fragment and its description, say in your answer that the file is not in the "
                "repository, and do not conclude it is a false positive from code you have not seen.")
    if evidence == EVIDENCE_SCAN_SNIPPET:
        return (f"SOURCE FILE NOT AVAILABLE. The file could not be retrieved from "
                f"{source_ref.detail}. The code below is only the fragment the scanner "
                "recorded as the match — its surrounding context, imports, callers and any "
                "validation applied before this point were NOT read. Use it to understand "
                "what the rule fired on, and do not conclude the finding is a false positive "
                "from code you have not seen.")
    if not retrieved:
        return (f"SOURCE NOT AVAILABLE. The file could not be retrieved from {source_ref.detail}. "
                "Assess the finding from its description only, and do not claim it is a false "
                "positive on the basis of code you have not seen.")
    if source_ref.immutable:
        return f"Source revision: {source_ref.detail}."
    return (f"Source revision: {source_ref.detail}. Treat any mismatch between the reported "
            "line and the code below as possible drift, not as proof the finding is wrong.")


def _clean(value) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
