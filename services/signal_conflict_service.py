"""
FDI-06 — signal conflicts, made visible.

The Assessment panel shows four independent signals about one finding:

* what the AI concluded (`AIReview`, via `describe_ai_assessment`),
* what the deterministic advisory verdict says (`NativeFindingAdvisoryVerdict`),
* whether CISA lists the CVE as exploited (`NativeVulnIntel`),
* whether a person already dismissed the finding as a false positive.

They normally agree. When they do not, the reader is left to notice it on their
own, and a page that shows "AI: Likely false positive" next to "CISA KEV" reads
as a contradiction with no explanation.

This module turns those disagreements into messages. Two deliberate limits:

* **It is display only.** Nothing here feeds a decision. The automatic
  false-positive gate already refuses on KEV/urgent/Critical
  (`threat_intel_service.auto_action_blocker`); this only makes the same
  tension visible to a person.
* **It is pure.** Values in, list of messages out — no session, no query, no
  model import. The finding page already holds every input, and the board rule
  is explicit that a conflict rule must not add a SELECT. Adding a rule means
  writing a `_rule_*` function and listing it in `_RULES`.

The tone is always the warning tone, never a severity colour: a KEV listing is
not "Critical" and a package mismatch is not "High". A conflict is a prompt to
look, not a severity of its own.
"""
import logging
from datetime import date, datetime

logger = logging.getLogger(__name__)

#: Tone every message carries. See the module docstring for why this is not
#: one of the severity tokens.
TONE = 'warning'

CONFLICT_AI_FP_VS_KEV = 'ai_fp_vs_kev'
CONFLICT_AI_FP_VS_ADVISORY_MATCH = 'ai_fp_vs_advisory_match'
CONFLICT_ADVISORY_MISMATCH_VS_AI_VALID = 'advisory_mismatch_vs_ai_valid'
CONFLICT_FP_MARKED_THEN_KEV = 'fp_marked_then_kev'

#: Classifications whose signals cannot contradict each other. License findings
#: are not vulnerabilities (FDI-00 Decision 7): they carry no CVE, no EPSS/KEV
#: and are excluded from AI review, so there is nothing for them to conflict
#: with. Listed explicitly rather than left to fall out of the predicates, so a
#: future rule cannot silently start firing on them.
_NO_CONFLICT_CLASSIFICATIONS = frozenset({'license'})


def _field(obj, key, default=None):
    """Read `key` from a dict or an object, so callers can pass either."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _as_date(value):
    """Coerce a date, a datetime or an ISO-8601 string to a `date`, or None."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace('Z', '+00:00')).date()
    except ValueError:
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            return None


def ai_recommends_false_positive(review):
    """True when the AI's own verdict is "this finding is a false positive".

    `status_type` is not optional here. `verdict` means opposite things on the
    two review flows: on AUTO_TRIAGE the AI reviews the FINDING and `flagged`
    means "probably a false positive", while on false_p/risk_accepted it
    reviews a HUMAN'S DISMISSAL and `flagged` means the dismissal was wrong.
    Reading `verdict` without the flow inverts the answer — the same mistake
    `describe_ai_assessment` exists to prevent.

    This is the canonical predicate: `routes/projects.py` derives its
    `ai_fp_candidate` (which gates the "apply AI false positive" button) from
    it, so the button and the conflict notice can never disagree about what the
    AI said.
    """
    if review is None:
        return False
    if _field(review, 'status_type') != 'AUTO_TRIAGE':
        return False
    if _field(review, 'verdict') not in ('flagged', 'disagree'):
        return False
    if _field(review, 'assessment') not in (None, 'false_positive'):
        return False
    return not bool(_field(review, 'reverted'))


def ai_confirms_valid(review):
    """True when the AI reviewed the FINDING and called it a real one."""
    if review is None:
        return False
    if _field(review, 'status_type') != 'AUTO_TRIAGE':
        return False
    if _field(review, 'verdict') not in ('confirmed', 'agree'):
        return False
    return not bool(_field(review, 'reverted'))


def _advisory_package_names(advisory_verdict):
    """Distinct package names the advisory named, in first-seen order."""
    packages = _field(advisory_verdict, 'advisory_packages') or []
    names = []
    for package in packages:
        name = package if isinstance(package, str) else _field(package, 'name')
        if name and name not in names:
            names.append(name)
    return names


def _message(code, text):
    return {'code': code, 'tone': TONE, 'message': text}


def _build_context(classification, finding, advisory_verdict, resolved_intel,
                   completed_review, fp_decided_at):
    return {
        'classification': classification,
        'false_p': bool(_field(finding, 'false_p', False)),
        'kev': bool(_field(resolved_intel, 'kev', False)),
        'kev_date_added': _as_date(_field(resolved_intel, 'kev_date_added')),
        'advisory_verdict': _field(advisory_verdict, 'verdict'),
        'advisory_packages': _advisory_package_names(advisory_verdict),
        'ai_recommends_fp': ai_recommends_false_positive(completed_review),
        'ai_confirms_valid': ai_confirms_valid(completed_review),
        'fp_decided_at': _as_date(fp_decided_at),
    }


def _rule_ai_fp_vs_kev(ctx):
    """AI proposes a false positive while CISA lists the CVE as exploited."""
    # Suppressed once the finding is already dismissed: the AI agreeing with a
    # decision that was made is not a conflict. `_rule_fp_marked_then_kev`
    # covers that state instead.
    if not ctx['ai_recommends_fp'] or ctx['false_p'] or not ctx['kev']:
        return None
    return _message(
        CONFLICT_AI_FP_VS_KEV,
        'AI suggests a false positive, but the CVE is in CISA KEV — it is '
        'known to be actively exploited.',
    )


def _rule_ai_fp_vs_advisory_match(ctx):
    """AI proposes a false positive while the advisory names this package."""
    if not ctx['ai_recommends_fp'] or ctx['false_p']:
        return None
    if ctx['advisory_verdict'] != 'match':
        return None
    return _message(
        CONFLICT_AI_FP_VS_ADVISORY_MATCH,
        'AI suggests a false positive, but the advisory names this package '
        'directly (match).',
    )


def _rule_advisory_mismatch_vs_ai_valid(ctx):
    """The advisory names another package while the AI calls the finding real."""
    if ctx['advisory_verdict'] != 'mismatch' or not ctx['ai_confirms_valid']:
        return None
    names = ctx['advisory_packages']
    named = f" ({', '.join(names)})" if names else ''
    return _message(
        CONFLICT_ADVISORY_MISMATCH_VS_AI_VALID,
        f'The advisory names another package{named}, while AI finds the '
        'finding real — a person needs to decide.',
    )


def _rule_fp_marked_then_kev(ctx):
    """A finding dismissed as a false positive whose CVE is now in KEV."""
    if not ctx['false_p'] or not ctx['kev']:
        return None
    added, decided = ctx['kev_date_added'], ctx['fp_decided_at']
    # The KEV-added date is only in `NativeVulnIntel`; when either date is
    # missing the rule still fires, it just cannot say "after" with evidence,
    # so it states the present tense instead of guessing the order.
    if added and decided and added > decided:
        return _message(
            CONFLICT_FP_MARKED_THEN_KEV,
            f"The CVE was added to CISA KEV ({added.isoformat()}) after the "
            f"false-positive decision ({decided.isoformat()}) — review it again.",
        )
    return _message(
        CONFLICT_FP_MARKED_THEN_KEV,
        'The finding is marked false positive, but the CVE is now in CISA '
        'KEV — review it again.',
    )


#: Order is the order the messages are shown in.
_RULES = (
    _rule_ai_fp_vs_kev,
    _rule_ai_fp_vs_advisory_match,
    _rule_advisory_mismatch_vs_ai_valid,
    _rule_fp_marked_then_kev,
)


def detect_signal_conflicts(classification=None, finding=None,
                            advisory_verdict=None, resolved_intel=None,
                            completed_review=None, fp_decided_at=None):
    """Messages for signals that contradict each other; `[]` when they agree.

    Every argument is a value the finding page has already loaded:

    * `classification` — the finding's source classification,
    * `finding` — the finding dict/object (only `false_p` is read),
    * `advisory_verdict` — `NativeFindingAdvisoryVerdict` (or its dict form),
    * `resolved_intel` — `threat_intel_service.ResolvedIntel`,
    * `completed_review` — the newest COMPLETED `AIReview`, not the newest row,
      since the sweep's failed retries sit on top of the review that ran,
    * `fp_decided_at` — when the live false-positive decision was taken.

    Returns a list of `{'code', 'tone', 'message'}` dicts. An empty list means
    there is nothing to draw — the panel renders nothing at all, not an empty
    box.
    """
    if classification in _NO_CONFLICT_CLASSIFICATIONS:
        return []
    ctx = _build_context(classification, finding, advisory_verdict,
                         resolved_intel, completed_review, fp_decided_at)
    messages = []
    for rule in _RULES:
        message = rule(ctx)
        if message is not None:
            messages.append(message)
    return messages
