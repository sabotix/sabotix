"""ADV-25: kernel CVEs that Trivy reports on `linux-libc-dev` in a container image, closed as false positives.

`linux-libc-dev` holds the Linux kernel's userspace API headers (`/usr/include/linux/...`), used to compile programs
against glibc. It holds no kernel code that runs, and a container runs on its host's kernel. Distributions file kernel
CVEs against the source package `linux`, and Trivy matches them to every binary package built from it; in a container
image that is only this one. Plan: internal plan ADV-25 (user decision 2026-10-04:
option (d), K1-K7 as recommended).

One rule, `decide`, used by every path:
- the live path: `run_kernel_header_pass`, from the nightly threat intel chain (`run_kernel_header_sweep`, after the
  advisory steps, so it reads this morning's KEV) and after an import (`trigger_kernel_header_check`);
- the first run: the RETRO-01 kind `kernel_header_fp` (services/retro_kernel_header_fp.py), with a preview, a typed
  count and an undo. That kind works whether or not the switch is on, so the existing findings are closed only with
  the count an admin saw.

What the rule closed is the false positive in force whose `false_positive` lifecycle event names this rule's system
actor (`rule_closures`); no column of its own (no migration). It is reopened by the same pass when:
- the CVE enters CISA KEV, or the finding becomes urgent (`kev_or_urgent_blocker`);
- an open kernel package appears in the same scan;
- the switch is off and was turned off after the closure (K5: "no rule, no decision"). Closures made after the switch
  went off (a retroactive run while it is off) stay.
A person who reopens a closed finding wins: the rule never closes it again (`fp_withdrawn`), and neither after an admin
undid a retroactive run that closed it (`run_undone`).

KEV and urgent findings are never closed (K6): they get one system note that says where the real fix is.

Cost (ADV-25b): `decide` asks the database several questions per finding. A caller that decides many findings first
calls `prefetch(session, ids, memo)`, which reads each fact for all of them in one statement and stores it in the
memo; `decide` then reads the memo and only a finding the prefetch did not cover still queries. The decision is the
same either way: the prefetch runs the same predicates, and `tests/test_adv_25b_preview_batching.py` compares them
finding by finding. The RETRO preview (one web request) and apply, and the live pass, use it.
"""
import logging
import re
from datetime import datetime, timezone

from sqlalchemy import and_, func, or_

from services.threat_intel_service import BLOCK_VERIFIED

logger = logging.getLogger(__name__)

SETTING_KEY = 'OS_KERNEL_HEADER_AUTO_FP_ENABLED'
PACKAGE = 'linux-libc-dev'
#: An open finding of one of these packages in the same scan means the scan saw a real kernel (a host, a root
#: filesystem or a VM image, or an image that ships a kernel): the rule then leaves the whole scan to people.
#: Debian/Ubuntu binary packages of the `linux` source, and the RHEL family's `kernel*`.
KERNEL_PACKAGE_PATTERNS = ('linux-image-%', 'linux-modules-%', 'linux-headers-%', 'kernel%')
#: A Trivy image target: `image[:tag | @sha256:digest] (<distribution> <version>)`, as the organizer's measurement
#: read it (plan, "Ölçüm"), plus an optional `host:port/` registry prefix that measurement's pattern had no room for.
#: A filesystem, rootfs or repository target starts with `/` or `.`; a `trivy k8s` finding's path is the resource.
IMAGE_TARGET_RE = re.compile(
    r'(?:[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]+/)?'
    r'[A-Za-z0-9][A-Za-z0-9._/-]*(?::[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})? \([a-z][a-z0-9.+-]* [^()]*\)')

SYSTEM_ACTOR_NAME = 'Kernel header auto FP'
SYSTEM_ACTOR_EMAIL = 'kernel-header-fp@secops.local'
#: Every bundle this rule creates is named with this prefix and the finding's id.
FP_NAME_PREFIX = 'Auto FP: kernel CVE on linux-libc-dev (container image)'
NOTE_PREFIX = 'Automatically marked as False Positive'
SWEEP_JOB_NAME = 'kernel_header_auto_fp'
SWEEP_CLAIM_NAME = 'kernel_header_auto_fp_job'

#: The fixed justification (stored, English like every stored decision; the finding page shows it as written).
JUSTIFICATION = (
    "Kernel CVE reported on linux-libc-dev in a container image (ADV-25). linux-libc-dev holds only the Linux "
    "kernel's userspace API headers (/usr/include/linux, used to compile programs against glibc); it contains no "
    "kernel code that runs. A container runs on its host's kernel: this image cannot carry the vulnerable code, and "
    "upgrading the package in the image does not change the host kernel. Distributions file kernel CVEs against the "
    "source package 'linux', and Trivy matches them to every binary package built from it; its maintainers say the "
    "headers package is unlikely to be affected (aquasecurity/trivy discussion #6562) and proposed skipping such "
    "packages in container images (aquasecurity/trivy issue #9292). Grype ignores these matches by default since "
    "v0.76 (anchore/grype PR #1787). Where the risk is: the host kernel and the pod's security profile. Sources: "
    "https://packages.debian.org/trixie/linux-libc-dev, https://packages.ubuntu.com/noble/linux-libc-dev, "
    "https://github.com/aquasecurity/trivy/discussions/6562, https://github.com/aquasecurity/trivy/issues/9292, "
    "https://github.com/anchore/grype/pull/1787."
)

#: K6: the one-time note on a KEV or urgent finding the rule leaves open. The marker finds it again.
KEV_NOTE_MARKER = '[ADV-25 kernel header rule]'
KEV_NOTE = (
    KEV_NOTE_MARKER + " Not closed automatically: this CVE is in CISA KEV or the finding's risk level is urgent. The "
    "package it names, linux-libc-dev, holds only the kernel's userspace headers; the image does not run that code, "
    "and upgrading the package in the image does not remove the risk. The fix is on the host: the node's kernel must "
    "carry the patched version."
)
#: CVE-2026-31431 ("Copy Fail", algif_aead / AF_ALG): the mitigation the vendors name until the host is patched.
KEV_NOTE_EXTRA = {
    'CVE-2026-31431': (
        " For CVE-2026-31431 (Copy Fail, AF_ALG / algif_aead), until the host kernel is patched, a seccomp profile "
        "that denies AF_ALG sockets to the pod blocks the exploit path (Red Hat RHSB-2026-002 also names "
        "initcall_blacklist=algif_aead_init on the node)."
    ),
}

# Refusal reason codes (the RETRO-01 preview counts them).
REASON_GONE = 'gone'
REASON_NOT_OPEN = 'not_open'
REASON_PACKAGE_NAME = 'package_name_case'
REASON_NO_CVE = 'no_cve'
REASON_NOT_TRIVY = 'not_trivy'
REASON_NOT_IMAGE = 'not_image_target'
REASON_KERNEL_IN_TEST = 'kernel_package_in_test'
REASON_KEV_OR_URGENT = 'kev_or_urgent'
REASON_INTEL_UNAVAILABLE = 'intel_unavailable'
REASON_HUMAN_ASSESSMENT = 'human_assessment'
#: AUTOCLOSE-VERIFIED-01: a person verified the finding (`threat_intel_service.verified_blocker`).
REASON_VERIFIED = BLOCK_VERIFIED
REASON_HUMAN_ACTION = 'human_action'
REASON_FP_WITHDRAWN = 'fp_withdrawn'
REASON_RUN_UNDONE = 'run_undone'

# Why a finding the rule closed is reopened.
REOPEN_SWITCHED_OFF = 'switched_off'
REOPEN_KEV_OR_URGENT = 'kev_or_urgent'
REOPEN_KERNEL_IN_TEST = 'kernel_package_in_test'
REOPEN_REASONS = {
    REOPEN_SWITCHED_OFF: 'The kernel header rule (ADV-25) was switched off; what it closed is open again.',
    REOPEN_KEV_OR_URGENT: ('The CVE is now in CISA KEV or the finding is urgent: the kernel header rule (ADV-25) '
                           'never closes those. The fix is on the host kernel.'),
    REOPEN_KERNEL_IN_TEST: ('An open kernel package is now in the same scan, so the scan saw a real kernel: the '
                            'kernel header rule (ADV-25) leaves it to people.'),
}


def _now():
    return datetime.now(timezone.utc)


def _naive(value):
    if value is None:
        return None
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def actor():
    from utils.audit import system_actor
    return system_actor(SYSTEM_ACTOR_NAME, email=SYSTEM_ACTOR_EMAIL)


def fp_name(finding_id):
    return f'{FP_NAME_PREFIX}, finding #{finding_id}'


def rule_enabled(settings=None) -> bool:
    from services.setting_registry import default_of
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    return parse_bool(settings.get(SETTING_KEY), default_of(SETTING_KEY), key=SETTING_KEY)


def ensure_system_user(session):
    """The rule's NativeAppUser, created on first use and committed: the bundle names it as its author. The FP path
    runs with commit=False, which never creates a user."""
    from services.finding_state_service import _resolve_user_id
    user_id = _resolve_user_id(session, SYSTEM_ACTOR_EMAIL, SYSTEM_ACTOR_NAME, commit=True)
    session.commit()
    return user_id


# -- the one rule -------------------------------------------------------------------------------------------------------

def is_image_target(file_path) -> bool:
    return bool(IMAGE_TARGET_RE.fullmatch((file_path or '').strip()))


def _memo_get(memo, key, compute):
    if memo is None:
        return compute()
    if key not in memo:
        memo[key] = compute()
    return memo[key]


_MISSING = object()


def _prefetched(memo, key):
    """A fact `prefetch` stored for one finding, or `_MISSING`. Never stored lazily: a finding's state changes with
    its decision, and only the prefetch knows when its read was made."""
    return _MISSING if memo is None else memo.get(key, _MISSING)


def _is_open(session, finding_id, memo=None) -> bool:
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    known = _prefetched(memo, ('open', finding_id))
    if known is not _MISSING:
        return known
    return session.query(NativeFinding.id).filter(
        NativeFinding.id == finding_id, FindingsService._robust_active_filter()).first() is not None


def _is_trivy(session, finding, memo) -> bool:
    if 'trivy' in {str(tag).strip().lower() for tag in (finding.tags or [])}:
        return True

    def tool_name():
        from models.native import NativeScanTool, NativeTest
        return (session.query(NativeScanTool.name).join(NativeTest, NativeTest.scan_tool_id == NativeScanTool.id)
                .filter(NativeTest.id == finding.test_id).scalar())
    name = _memo_get(memo, ('tool', finding.test_id), tool_name)
    return (name or '').strip().lower().startswith('trivy')


def kernel_package_in_test(session, test_id, memo=None) -> bool:
    """Whether an open finding in this scan names a real kernel package (`KERNEL_PACKAGE_PATTERNS`)."""
    from models.native import NativeFinding
    from services.findings_service import FindingsService

    def compute():
        name = func.lower(NativeFinding.component_name)
        return session.query(NativeFinding.id).filter(
            NativeFinding.test_id == test_id, FindingsService._robust_active_filter(),
            or_(*[name.like(pattern) for pattern in KERNEL_PACKAGE_PATTERNS])).first() is not None
    return _memo_get(memo, ('kernel', test_id), compute)


def scope_refusal(session, finding, memo=None):
    """Whether the finding is the rule's case at all, before any blocker: its reason code, or None.

    The package name is compared exactly. Debian Policy allows only lower case in a package name, so dpkg and Trivy
    never write another spelling; a finding that does came from somewhere else and is counted apart
    (`package_name_case`) instead of being folded in (the candidate query reads it case-insensitively, so the preview
    shows it).
    """
    if finding is None:
        return REASON_GONE
    if not _is_open(session, finding.id, memo):
        return REASON_NOT_OPEN
    if (finding.component_name or '').strip() != PACKAGE:
        return REASON_PACKAGE_NAME
    if not (finding.cve or '').strip().upper().startswith('CVE-'):
        return REASON_NO_CVE
    if not _is_trivy(session, finding, memo):
        return REASON_NOT_TRIVY
    if not is_image_target(finding.file_path):
        return REASON_NOT_IMAGE
    if kernel_package_in_test(session, finding.test_id, memo):
        return REASON_KERNEL_IN_TEST
    return None


def blocker_refusal(session, finding, memo=None):
    """KEV and urgent stay with people (`kev_or_urgent_blocker`, the rule every automatic close shares)."""
    from services.advisory_identity import effective_cve
    from services.threat_intel_service import BLOCK_INTEL_UNAVAILABLE, kev_or_urgent_blocker
    intel_map = _prefetched(memo, 'intel_map')
    cve = effective_cve(finding)
    if intel_map is _MISSING or (cve and cve not in intel_map.built_for):
        # No prefetch, or a CVE it was not built from: the map says "no row" only for CVEs it was built from.
        intel_map = None
    blocker = kev_or_urgent_blocker(finding, session=session, vuln_intel_map=intel_map)
    if blocker is None:
        return None
    return REASON_INTEL_UNAVAILABLE if blocker == BLOCK_INTEL_UNAVAILABLE else REASON_KEV_OR_URGENT


def _withdrawn_filter():
    from models.native import NativeFindingLifecycleEvent
    return and_(NativeFindingLifecycleEvent.old_state == 'false_positive',
                NativeFindingLifecycleEvent.new_state != 'false_positive',
                or_(NativeFindingLifecycleEvent.actor_email.is_(None),
                    NativeFindingLifecycleEvent.actor_email != SYSTEM_ACTOR_EMAIL))


def fp_ever_withdrawn(session, finding_id, memo=None) -> bool:
    """Whether anyone but this rule ever took the finding out of a false positive (ADV-13's sticky rule)."""
    from models.native import NativeFindingLifecycleEvent
    known = _prefetched(memo, ('withdrawn', finding_id))
    if known is not _MISSING:
        return known
    return session.query(NativeFindingLifecycleEvent.id).filter(
        NativeFindingLifecycleEvent.finding_id == finding_id, _withdrawn_filter()).first() is not None


def _undone_filter():
    from models.retro import ITEM_UNDONE, RetroRun, RetroRunItem
    from services.retro_kernel_header_fp import KIND_KEY
    return and_(RetroRunItem.state == ITEM_UNDONE, RetroRun.kind == KIND_KEY)


def run_undone(session, finding_id, memo=None) -> bool:
    """Whether an admin undid a retroactive run of this rule that had closed the finding."""
    from models.retro import RetroRun, RetroRunItem
    known = _prefetched(memo, ('undone', finding_id))
    if known is not _MISSING:
        return known
    return session.query(RetroRunItem.id).join(RetroRun, RetroRun.id == RetroRunItem.run_id).filter(
        RetroRunItem.finding_id == finding_id, _undone_filter()).first() is not None


def human_refusal(session, finding, memo=None):
    """A decision a person made about this finding, which the rule does not override."""
    from models.dashboard import AIReview
    from models.native import NativeFindingAdvisoryVerdict
    from services.threat_intel_service import verified_blocker
    if verified_blocker(finding):
        return REASON_VERIFIED
    assessed = _prefetched(memo, ('assessed', finding.id))
    if assessed is _MISSING:
        assessed = session.query(AIReview.id).filter(AIReview.finding_id == finding.id,
                                                     AIReview.human_assessment.isnot(None)).first() is not None
    if assessed:
        return REASON_HUMAN_ASSESSMENT
    acted = _prefetched(memo, ('acted', finding.id))
    if acted is _MISSING:
        verdict = session.get(NativeFindingAdvisoryVerdict, finding.id)
        acted = bool(verdict is not None and verdict.human_action)
    if acted:
        return REASON_HUMAN_ACTION
    if fp_ever_withdrawn(session, finding.id, memo):
        return REASON_FP_WITHDRAWN
    if run_undone(session, finding.id, memo):
        return REASON_RUN_UNDONE
    return None


def decide(session, finding, memo=None):
    """(eligible, reason code): may the rule mark this finding false positive now? The one rule of every path.

    In order: it is the rule's case (`scope_refusal`), it is not KEV or urgent (`blocker_refusal`), and no person
    decided otherwise (`human_refusal`). `memo` is a dict kept for one pass: the scan tool and kernel package per
    scan, and what `prefetch` read for the findings it covered. None or `{}` asks the database every time.
    """
    reason = (scope_refusal(session, finding, memo) or blocker_refusal(session, finding, memo)
              or human_refusal(session, finding, memo))
    return (reason is None), reason


#: Ids per prefetch statement. psycopg2 interpolates parameters on the client, so the driver sets no ceiling; this
#: keeps one statement a sane size, and is larger than the production candidate set (3,293) so that set is one.
PREFETCH_CHUNK = 10000


def prefetch(session, finding_ids, memo, *, include_open=True):
    """Read the facts `decide` needs for `finding_ids` in a few statements and store them in `memo`.

    The statements are fixed in number (a few per scan, plus one per `PREFETCH_CHUNK` ids for each fact), where
    deciding one finding at a time asks six questions each. `decide(session, finding, memo)` then answers from the
    memo for these findings and queries for any other; the answers are the ones its own queries give.

    `include_open=False` leaves "is it open" to `decide`: a caller that locks each finding first (the live pass)
    must read the state after its lock, not before. Scan tool and kernel package per scan are shared as before
    (`setdefault`: a value the run already holds stays, as it did when `decide` stored it itself).
    """
    from models.dashboard import AIReview
    from models.native import (NativeFinding, NativeFindingAdvisoryVerdict, NativeFindingLifecycleEvent,
                               NativeScanTool, NativeTest, NativeVulnIntel)
    from models.retro import RetroRun, RetroRunItem
    from services.advisory_identity import effective_cve
    from services.findings_service import FindingsService
    from services.threat_intel_service import _IntelMap
    from utils.bulk_sql import chunked

    class _PrefetchedIntel(_IntelMap):
        """`n_vuln_intel` rows for `built_for` CVEs: a miss there means "no row" only for a CVE in that set."""

        built_for = frozenset()

    ids = sorted(set(finding_ids))
    if not ids:
        return memo
    covered, test_ids, cves, open_ids = set(), set(), set(), set()
    for part in chunked(ids, PREFETCH_CHUNK):
        rows = session.query(NativeFinding.id, NativeFinding.test_id, NativeFinding.cve, NativeFinding.resolved_cve,
                             FindingsService._robust_active_filter()).filter(NativeFinding.id.in_(part)).all()
        for finding_id, test_id, cve, resolved_cve, is_open in rows:
            covered.add(finding_id)
            test_ids.add(test_id)
            effective = effective_cve({'cve': cve, 'resolved_cve': resolved_cve})
            if effective:
                cves.add(effective)
            if is_open:
                open_ids.add(finding_id)

    def flagged(query_for):
        """Ids among `covered` that `query_for(part)` returns, as a set."""
        found = set()
        for part in chunked(sorted(covered), PREFETCH_CHUNK):
            found.update(finding_id for (finding_id,) in query_for(part))
        return found

    assessed = flagged(lambda part: session.query(AIReview.finding_id).filter(
        AIReview.finding_id.in_(part), AIReview.human_assessment.isnot(None)).distinct())
    acted = flagged(lambda part: session.query(NativeFindingAdvisoryVerdict.finding_id).filter(
        NativeFindingAdvisoryVerdict.finding_id.in_(part),
        NativeFindingAdvisoryVerdict.human_action.isnot(None), NativeFindingAdvisoryVerdict.human_action != ''))
    withdrawn = flagged(lambda part: session.query(NativeFindingLifecycleEvent.finding_id).filter(
        NativeFindingLifecycleEvent.finding_id.in_(part), _withdrawn_filter()).distinct())
    undone = flagged(lambda part: session.query(RetroRunItem.finding_id).join(
        RetroRun, RetroRun.id == RetroRunItem.run_id).filter(RetroRunItem.finding_id.in_(part),
                                                             _undone_filter()).distinct())

    intel = _PrefetchedIntel()
    intel.built_for = frozenset(cves)
    try:
        for part in chunked(sorted(cves), PREFETCH_CHUNK):
            intel.update({row.cve: row for row in session.query(NativeVulnIntel).filter(NativeVulnIntel.cve.in_(part))})
    except Exception:
        # The same answer a failed single lookup gives: no row, and `lookup_failed` (nothing closes).
        logger.warning('Kernel header rule: the threat intel prefetch failed', exc_info=True)
        session.rollback()
        intel = _PrefetchedIntel()
        intel.built_for = frozenset(cves)
        intel.failed = True
    memo['intel_map'] = intel

    tools = {}
    for part in chunked(sorted(test_ids), PREFETCH_CHUNK):
        tools.update(session.query(NativeTest.id, NativeScanTool.name)
                     .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                     .filter(NativeTest.id.in_(part)).all())
    name = func.lower(NativeFinding.component_name)
    with_kernel = set()
    for part in chunked(sorted(test_ids), PREFETCH_CHUNK):
        with_kernel.update(test_id for (test_id,) in session.query(NativeFinding.test_id).filter(
            NativeFinding.test_id.in_(part), FindingsService._robust_active_filter(),
            or_(*[name.like(pattern) for pattern in KERNEL_PACKAGE_PATTERNS])).distinct())
    for test_id in test_ids:
        memo.setdefault(('tool', test_id), tools.get(test_id))
        memo.setdefault(('kernel', test_id), test_id in with_kernel)

    for finding_id in covered:
        if include_open:
            memo[('open', finding_id)] = finding_id in open_ids
        memo[('assessed', finding_id)] = finding_id in assessed
        memo[('acted', finding_id)] = finding_id in acted
        memo[('withdrawn', finding_id)] = finding_id in withdrawn
        memo[('undone', finding_id)] = finding_id in undone
    return memo


def candidate_ids(session, finding_ids=None):
    """Open findings whose package reads `linux-libc-dev` in any case, by id. `decide` judges each."""
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    query = session.query(NativeFinding.id).filter(func.lower(NativeFinding.component_name) == PACKAGE,
                                                   FindingsService._robust_active_filter())
    if finding_ids is not None:
        ids = list(finding_ids)
        if not ids:
            return []
        query = query.filter(NativeFinding.id.in_(ids))
    return [finding_id for (finding_id,) in query.order_by(NativeFinding.id)]


# -- closing and noting -----------------------------------------------------------------------------------------------

def close_finding(session, finding, *, detail_suffix=''):
    """Mark `finding` false positive through the one FP path, with its audit row in the same transaction. Commits
    nothing. Returns (bundle, staged audit entry), or None when the FP path refused (already a false positive)."""
    from services.false_positive_service import mark_false_positive
    from utils.audit import log_action
    bundle = mark_false_positive(
        finding.id, actor=actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
        justification=JUSTIFICATION, fp_name=fp_name(finding.id), note_prefix=NOTE_PREFIX, commit=False)
    if bundle is None:
        return None
    entry = log_action('kernel_header_auto_fp', target_type='finding', target_id=finding.id,
                       detail=(f'Marked finding #{finding.id} false positive: kernel CVE {finding.cve} on '
                               f'linux-libc-dev in a container image (ADV-25).{detail_suffix}'),
                       actor=actor(), session=session, commit=False)
    return bundle, entry


def kev_note_text(finding) -> str:
    return KEV_NOTE + KEV_NOTE_EXTRA.get((finding.cve or '').strip().upper(), '')


def has_kev_note(session, finding_id) -> bool:
    from models.native import NativeNote
    return session.query(NativeNote.id).filter(NativeNote.finding_id == finding_id,
                                               NativeNote.entry.startswith(KEV_NOTE_MARKER)).first() is not None


def add_kev_note(session, finding, author_id):
    """K6: the one system note on a KEV or urgent finding the rule leaves open; the status is not touched. Commits
    nothing. Returns the staged audit entry, or None when the note is there already."""
    from models.native import NativeNote
    from utils.audit import log_action
    if has_kev_note(session, finding.id):
        return None
    session.add(NativeNote(finding_id=finding.id, entry=kev_note_text(finding), date=_now(), author_id=author_id,
                           private=False))
    return log_action('kernel_header_kev_note', target_type='finding', target_id=finding.id,
                      detail=(f'Left finding #{finding.id} open (KEV or urgent) and noted that the fix is on the '
                              f'host kernel (ADV-25).'),
                      actor=actor(), session=session, commit=False)


# -- what the rule closed, and reopening it -----------------------------------------------------------------------------

def _closures_query(session):
    from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFindingLifecycleEvent
    return (session.query(NativeFalsePositiveFinding.finding_id, NativeFalsePositive.id,
                          NativeFindingLifecycleEvent.created_at)
            .join(NativeFalsePositive, NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
            .join(NativeFindingLifecycleEvent, and_(
                NativeFindingLifecycleEvent.finding_id == NativeFalsePositiveFinding.finding_id,
                NativeFindingLifecycleEvent.event_type == 'false_positive',
                NativeFindingLifecycleEvent.actor_email == SYSTEM_ACTOR_EMAIL,
                NativeFindingLifecycleEvent.decision_ref == func.concat('fp:', NativeFalsePositive.id)))
            .filter(NativeFalsePositive.retired_at.is_(None),
                    # The name narrows the scan cheaply (an import reads this gate); the event decides.
                    NativeFalsePositive.name.startswith(FP_NAME_PREFIX, autoescape=True)))


def rule_closures(session, finding_ids=None) -> dict:
    """{finding id: (bundle id, closed at)}: every finding whose false positive in force this rule made.

    Known by the bundle's name and its own `false_positive` lifecycle event, which names this rule's system actor: no
    column, and a bundle a person names like the rule's is not mistaken for it. A withdrawn (retired) bundle is not in
    force.
    """
    from models.native import NativeFalsePositiveFinding
    query = _closures_query(session)
    if finding_ids is not None:
        ids = list(finding_ids)
        if not ids:
            return {}
        query = query.filter(NativeFalsePositiveFinding.finding_id.in_(ids))
    return {finding_id: (bundle_id, _naive(closed_at)) for finding_id, bundle_id, closed_at in query}


def has_rule_closures(session) -> bool:
    return _closures_query(session).first() is not None


def switched_off_since(session):
    """When the switch was last turned off (naive UTC), or None when it is not known to have been.

    Read from the setting's own row (a save that turned it off) and from the settings audit (a reset to the default,
    which deletes the row). Only asked while the switch is off.
    """
    from models import SystemSetting
    from models.dashboard import AuditLog
    from services.settings_service import parse_bool
    stamps = []
    row = session.get(SystemSetting, SETTING_KEY)
    if row is not None and row.updated_at is not None and not parse_bool(row.value, False, key=SETTING_KEY):
        stamps.append(_naive(row.updated_at))
    audited = session.query(func.max(AuditLog.timestamp)).filter(
        AuditLog.target_type == 'setting', AuditLog.target_id == SETTING_KEY,
        AuditLog.action.in_(('settings_update', 'settings_reset'))).scalar()
    if audited is not None:
        stamps.append(_naive(audited))
    return max(stamps) if stamps else None


def reopen_reason(session, finding, closed_at, *, off_since=None, memo=None):
    """Why a finding the rule closed must open again, or None."""
    if off_since is not None and closed_at is not None and closed_at < off_since:
        return REOPEN_SWITCHED_OFF
    from services.threat_intel_service import BLOCK_KEV, BLOCK_URGENT, kev_or_urgent_blocker
    if kev_or_urgent_blocker(finding, session=session) in (BLOCK_KEV, BLOCK_URGENT):
        return REOPEN_KEV_OR_URGENT
    if kernel_package_in_test(session, finding.test_id, memo):
        return REOPEN_KERNEL_IN_TEST
    return None


def reopen_finding(session, finding, reason_code, *, bundle_id=None, detail_suffix=''):
    """Withdraw the rule's false positive, with its audit row in the same transaction. Commits nothing.

    Returns the staged audit entry, or None when the finding is no longer the rule's to reopen (no longer a false
    positive, or the bundle in force is not the one the rule made).
    """
    from models.native import NativeFinding
    from services.finding_state_service import live_false_positive_bundles, transition_finding_status
    from utils.audit import log_action
    locked = session.query(NativeFinding).filter(NativeFinding.id == finding.id).with_for_update().one_or_none()
    if locked is None or not locked.false_p:
        return None
    if bundle_id is not None and bundle_id not in {b.id for b in live_false_positive_bundles(session, finding.id)}:
        return None
    reason = REOPEN_REASONS[reason_code] + detail_suffix
    ok, error = transition_finding_status(session, finding.id, 'false_p', False, actor=actor(),
                                          actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
                                          reason=reason, commit=False)
    if not ok:
        raise RuntimeError(f'finding #{finding.id}: {error}')
    return log_action('kernel_header_auto_fp_reopened', target_type='finding', target_id=finding.id,
                      detail=f'Reopened finding #{finding.id} ({reason_code}): {reason}', actor=actor(),
                      session=session, commit=False)


# -- the live pass ------------------------------------------------------------------------------------------------------

def pass_needed(session, settings=None) -> bool:
    """Whether a pass has anything to do: the switch is on, or something the rule closed is still closed (reopening
    does not wait for the switch). The nightly step and the import trigger ask here before anything else."""
    return rule_enabled(settings) or has_rule_closures(session)


#: Findings per prefetch in the live pass. It commits once per finding, so the facts are read for a slice at a time to
#: keep what a person decided meanwhile out of reach of only a short window.
LIVE_PREFETCH_SLICE = 200


def _bump(bucket, key):
    bucket[key] = bucket.get(key, 0) + 1


def run_kernel_header_pass(session, finding_ids=None, *, settings=None) -> dict:
    """Reopen what no longer holds, then (switch on) close what the rule allows and note KEV and urgent findings.

    `finding_ids` limits both halves to those findings (an import); None is every finding (the nightly step). One
    commit per finding, so a failure costs that finding only.
    """
    from models.native import NativeFinding
    from utils.async_sync import trigger_finding_sync
    from utils.audit import forward_audit
    enabled = rule_enabled(settings)
    stats = {'enabled': enabled, 'closed': 0, 'reopened': {}, 'noted': 0, 'refused': {}, 'failed': 0}
    memo = {}

    off_since = None if enabled else switched_off_since(session)
    for finding_id, (bundle_id, closed_at) in sorted(rule_closures(session, finding_ids).items()):
        finding = session.get(NativeFinding, finding_id)
        if finding is None:
            continue
        try:
            reason = reopen_reason(session, finding, closed_at, off_since=off_since, memo=memo)
            if reason is None:
                continue
            entry = reopen_finding(session, finding, reason, bundle_id=bundle_id)
            session.commit()
        except Exception:
            logger.exception('Kernel header rule: reopening finding #%s failed', finding_id)
            session.rollback()
            stats['failed'] += 1
            continue
        if entry is not None:
            forward_audit(entry)
            trigger_finding_sync(finding_id)
            _bump(stats['reopened'], reason)

    if not enabled:
        return stats

    author_id = ensure_system_user(session)
    pending = candidate_ids(session, finding_ids)
    for position, finding_id in enumerate(pending):
        if position % LIVE_PREFETCH_SLICE == 0:
            # The facts for the next slice, read together. Whether a finding is still open is read after its own lock.
            try:
                prefetch(session, pending[position:position + LIVE_PREFETCH_SLICE], memo, include_open=False)
            except Exception:
                logger.exception('Kernel header rule: the prefetch failed; deciding finding by finding')
                session.rollback()
        try:
            finding = (session.query(NativeFinding).filter(NativeFinding.id == finding_id)
                       .with_for_update().one_or_none())
            eligible, reason = decide(session, finding, memo)
            if not eligible:
                entry = add_kev_note(session, finding, author_id) if reason == REASON_KEV_OR_URGENT else None
                session.commit()
                _bump(stats['refused'], reason)
                if entry is not None:
                    forward_audit(entry)
                    stats['noted'] += 1
                continue
            closed = close_finding(session, finding)
            if closed is None:
                session.rollback()
                _bump(stats['refused'], 'fp_refused')
                continue
            session.commit()
        except Exception:
            logger.exception('Kernel header rule: closing finding #%s failed', finding_id)
            session.rollback()
            stats['failed'] += 1
            continue
        forward_audit(closed[1])
        trigger_finding_sync(finding_id)
        stats['closed'] += 1
    return stats


def trigger_kernel_header_check(app, finding_ids):
    """After an import: the pass for the imported findings, in the background; the import does not wait.

    The gate is read first, in the importing thread, so an import while the switch is off and nothing is closed
    starts no thread (the test suite imports a great deal).
    """
    import threading
    if not finding_ids:
        return
    from models import db
    try:
        if not pass_needed(db.session, app.config.get('SETTINGS_SERVICE')):
            return
    except Exception:
        logger.exception('Kernel header rule: the post-import gate could not be read')
        db.session.rollback()
        return
    ids = list(finding_ids)

    def _worker():
        with app.app_context():
            try:
                run_kernel_header_pass(db.session, ids, settings=app.config.get('SETTINGS_SERVICE'))
            except Exception:
                logger.exception('Kernel header rule: post-import pass failed')
                db.session.rollback()

    threading.Thread(target=_worker, daemon=True, name='kernel-header-fp').start()


def run_kernel_header_sweep(app):
    """The nightly step (services/intel_chain_service.py), after the advisory steps and this morning's KEV.

    Returns before its claim when there is nothing to do (switch off and nothing closed), so such a day records no
    run; otherwise claims the day across every worker and records `job_run('kernel_header_auto_fp')`.
    """
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    settings = app.config.get('SETTINGS_SERVICE')
    if not pass_needed(db.session, settings):
        return None
    if not claim_date(db.session, SWEEP_CLAIM_NAME, utc_today()):
        logger.info("Kernel header rule: another worker already claimed today's run, skipping.")
        return None
    with job_run(SWEEP_JOB_NAME) as outcome:
        stats = run_kernel_header_pass(db.session, settings=settings)
        logger.info('Kernel header rule pass: %s', stats)
        outcome.report(succeeded=stats['closed'] + sum(stats['reopened'].values()) + stats['noted'],
                       failed=stats['failed'], skipped=sum(stats['refused'].values()))
        return stats


# -- the settings page ----------------------------------------------------------------------------------------------------

def switch_confirmation(new_value):
    """The confirmation text for the switch (setting_registry `confirm_text`).

    On: how many findings the latest retroactive preview of this rule found to close (the first run goes through
    that page). Off: how many findings the rule has closed, which the next nightly run reopens (K5).
    """
    from flask_babel import gettext
    from models import db
    from services.settings_service import parse_bool
    if parse_bool(new_value, False):
        from models.retro import RetroRun
        from services.retro_kernel_header_fp import KIND_KEY
        run = (db.session.query(RetroRun).filter(RetroRun.kind == KIND_KEY)
               .order_by(RetroRun.previewed_at.desc(), RetroRun.id.desc()).first())
        if run is None:
            return gettext('No retroactive preview of this rule has been run, so how many open findings the next '
                           'nightly run would mark false positive is not known. Preview it under Retroactive '
                           'actions first.')
        return gettext('The latest retroactive preview (%(when)s UTC) found %(num)s open findings this rule marks '
                       'false positive. With the switch on, the nightly run and every import mark the ones still '
                       'open.', num=run.eligible_count, when=run.previewed_at.strftime('%Y-%m-%d %H:%M'))
    count = len(rule_closures(db.session))
    return gettext('%(num)s findings this rule marked false positive will be reopened by the next nightly run.',
                   num=count)
