"""What people read when an awaiting-fix acceptance (the No-Fix automatic risk acceptance) ends (NOFIX-REV-01-F4).

One place for the kinds and their sentences, so the finding's timeline note, the e-mail, the chat message and the digest
line of one retirement name the same thing and the same version. The kind comes from what the row says after the
retirement (`status`, `reopened_version`) and the threat-intel blocker code, nothing else.

The sentences are translated with the locale of whoever renders them (a recipient's language for the e-mail, the chat
language for a webhook); the timeline note is stored text and stays English, as every note this service wrote did.
"""
from flask_babel import gettext

# A published fix reopened the finding (the only kind the old reopen notification knew).
FIX_AVAILABLE = 'fix_available'
# A fix is published but another approved acceptance still covers the finding.
COVERED_ELSEWHERE = 'covered_elsewhere'
# The finding is terminal (mitigated, false positive, duplicate, out of scope).
CLOSED = 'closed'
# KEV or urgent: the threat-intel revoke.
THREAT_INTEL = 'threat_intel'
# Any other lost eligibility (not a package finding, a mitigation appeared, an ecosystem off the list, ...).
INELIGIBLE = 'ineligible'

RETIRE_KINDS = (FIX_AVAILABLE, COVERED_ELSEWHERE, CLOSED, THREAT_INTEL, INELIGIBLE)


def retire_kind(status: str, blocker: str | None = None) -> str:
    """The kind of a retirement from the status the tracking row took (`reopened`, `superseded`, `closed`,
    `ineligible`) and the threat-intel blocker code that caused it ('' when none)."""
    if status == 'reopened':
        return FIX_AVAILABLE
    if status == 'superseded':
        return COVERED_ELSEWHERE
    if status == 'closed':
        return CLOSED
    if blocker in ('kev_listed', 'urgent'):
        return THREAT_INTEL
    return INELIGIBLE


def retire_note(kind: str, package: str, version: str | None, reason: str | None) -> str:
    """The finding's timeline note (stored, English). The fix kind names `version`, the verified fix."""
    if kind == FIX_AVAILABLE:
        # F7: the feature's name is "awaiting-fix acceptance"; the version is the verified fix (C4).
        return (f"🔓 Newer version {version or '(unknown)'} became available for '{package}' "
                f"— awaiting-fix acceptance ended by the nightly check.")
    if kind == COVERED_ELSEWHERE:
        fix = f" (fixed in {version})" if version else ""
        return (f"🔓 Awaiting-fix acceptance for '{package}' ended by the nightly check{fix}; "
                f"another approved risk acceptance still covers this finding.")
    if kind == CLOSED:
        return (f"🔓 Awaiting-fix acceptance for '{package}' ended by the nightly check: the finding is "
                f"closed ({reason or 'terminal state'}).")
    return (f"🔓 Awaiting-fix acceptance for '{package}' revoked by the nightly check: "
            f"{reason or 'the finding no longer qualifies'}.")


def retire_headline(kind: str) -> str:
    """The headline of a kind that is not the fix reopen (that one keeps its own e-mail and chat texts)."""
    if kind == FIX_AVAILABLE:
        raise ValueError('the fix reopen has its own e-mail and chat texts')
    if kind == COVERED_ELSEWHERE:
        return gettext('Awaiting-fix acceptance ended: another acceptance covers the finding')
    if kind == CLOSED:
        return gettext('Awaiting-fix acceptance ended: the finding is closed')
    if kind == THREAT_INTEL:
        return gettext('Awaiting-fix acceptance revoked: threat intelligence changed')
    return gettext('Awaiting-fix acceptance revoked: the finding no longer qualifies')


def retire_sentence(kind: str, package: str, version: str | None) -> str:
    """The sentence of a kind that is not the fix reopen."""
    if kind == FIX_AVAILABLE:
        raise ValueError('the fix reopen has its own e-mail and chat texts')
    if kind == COVERED_ELSEWHERE:
        if version:
            return gettext(
                'Version %(version)s of %(package)s fixes this vulnerability, but another approved risk acceptance '
                'still covers the finding, so it stays accepted. The awaiting-fix acceptance was ended.',
                version=version, package=package)
        return gettext(
            'The awaiting-fix acceptance for %(package)s was ended. Another approved risk acceptance still covers '
            'the finding, so it stays accepted.', package=package)
    if kind == CLOSED:
        return gettext(
            'The finding for %(package)s is closed (mitigated, false positive, duplicate or out of scope), so its '
            'awaiting-fix acceptance was ended.', package=package)
    if kind == THREAT_INTEL:
        return gettext(
            'The vulnerability in %(package)s is now listed as known exploited (CISA KEV) or rated urgent, so it can '
            'no longer be accepted automatically. The awaiting-fix acceptance was revoked.', package=package)
    return gettext(
        'The finding for %(package)s no longer meets the rules for an awaiting-fix acceptance. The acceptance was '
        'revoked.', package=package)
