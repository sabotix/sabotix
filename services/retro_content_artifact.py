"""ADV-28 part 8: the content check's closures whose scanned file is not the artifact the scanner named, as a RETRO-01
kind (preview, typed count, apply, undo).

Dependency-Check names every jar of one group and version after the first one it matched, and the content check
compared that name, not the jar in `file_path` (production, 2026-10-14: 279 of 2,857 Maven closures). Each candidate
is one of:

- **reopen**: the scanned file is itself one of the advisory's packages, inside its vulnerable range or not comparable
  (`file_is_advisory_package`). The closure was wrong; it is reopened as the content check's own system actor, the
  way `apply_content_reopens` does, and the `file_is_advisory_package` blocker keeps it open afterwards. A closure a
  person already reopened is skipped (`fp_withdrawn`): it is theirs.
- **relabel**: otherwise the closure stands for now. The content check runs again for the scanned file's own
  coordinate and its answer is stored as the row's content result, with the scanner name's result kept in the
  evidence (`artifact.name_result`, `decides`). The status does not change here: a closure whose new result is not
  `absent` is reopened by the daily sweep's normal reopen pass (`apply_content_reopens`), one that stays `absent`
  stays closed. With the content check off nothing is downloaded and only the file's identity is recorded.
  The daily sweep rechecks these rows by itself (`record_content_results`), so a closure the sweep has already judged
  by its file is `already_recorded` here.

`component_name` is never rewritten (ADV-28 decision 4): a new name is a new finding identity, and the next
Dependency-Check import would give the old name again. The parser's fix is ADV-28-F1.

Undo: a reopened finding is marked false positive again through ADV-13's own path, unless anything decided about it
since; a relabel's evidence is only added to, so its undo changes nothing and counts as reversed.
"""
from flask_babel import lazy_gettext, ngettext

from services import advisory_content_service as acs

KIND_KEY = 'content_artifact_identity'
ACTION_REOPEN = 'reopen'
ACTION_RELABEL = 'relabel'

REASON_NO_VERDICT = 'no_verdict'
REASON_SAME_ARTIFACT = 'same_artifact'
REASON_NOT_CLOSED_BY_CHECK = 'not_closed_by_check'
REASON_FP_WITHDRAWN = acs.BLOCK_FP_WITHDRAWN
REASON_NOT_FALSE_POSITIVE = 'not_false_positive'
REASON_ALREADY_RECORDED = 'already_recorded'
REASON_VERDICT_NOT_CHECKED = acs.BLOCK_VERDICT_NOT_CHECKED

REASON_LABELS = {
    REASON_NO_VERDICT: lazy_gettext('No advisory verdict'),
    REASON_SAME_ARTIFACT: lazy_gettext('The scanned file is the artifact the scanner named'),
    REASON_NOT_CLOSED_BY_CHECK: lazy_gettext('Not closed by the content check'),
    REASON_FP_WITHDRAWN: lazy_gettext('A person reopened it after a false positive'),
    REASON_NOT_FALSE_POSITIVE: lazy_gettext('No longer a false positive'),
    REASON_ALREADY_RECORDED: lazy_gettext("The scanned file already decides the result"),
    REASON_VERDICT_NOT_CHECKED: lazy_gettext('The name verdict is no longer one the content check applies to'),
}


def _verdict(finding):
    return getattr(finding, 'advisory_verdict', None) if finding is not None else None


class ContentArtifactIdentityKind:
    key = KIND_KEY
    settings_keys = ('ADV_CONTENT_CHECK_ENABLED',)
    system_actor_name = acs.SYSTEM_ACTOR_NAME
    uses_memo = True

    def title(self):
        return lazy_gettext("Content check closures whose scanned file is not the scanner's name")

    def live_mode(self):
        return lazy_gettext("Live: the daily content sweep judges each scanned file by its own coordinate")

    def count_label(self, count):
        return ngettext('closure would be reopened or judged by its scanned file',
                        'closures would be reopened or judged by their scanned file', count)

    def reason_label(self, code):
        return REASON_LABELS.get(code, code)

    def fingerprint_extra(self, session):
        return None

    def candidates(self, session, snapshot):
        """This check's closures (and the ones a person reopened since) of a finding whose `file_path` is an archive
        that names another artifact than the scanner did."""
        from sqlalchemy import func, or_
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services.artifact_identity import ARCHIVE_SUFFIXES, differing_identity
        path = func.lower(func.trim(NativeFinding.file_path))
        rows = (session.query(NativeFinding)
                .join(NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
                .filter(NativeFindingAdvisoryVerdict.auto_action.in_((acs.AUTO_DISMISSED, acs.HUMAN_REOPENED)),
                        or_(*[path.like(f'%{suffix}') for suffix in ARCHIVE_SUFFIXES]))
                .order_by(NativeFinding.id))
        return [finding.id for finding in rows if differing_identity(finding) is not None]

    def _action(self, session, finding):
        """(action or None, reason or None)."""
        from services.artifact_identity import differing_identity
        verdict = _verdict(finding)
        if verdict is None:
            return None, REASON_NO_VERDICT
        identity = differing_identity(finding)
        if identity is None:
            return None, REASON_SAME_ARTIFACT
        if verdict.auto_action == acs.HUMAN_REOPENED:
            return None, REASON_FP_WITHDRAWN
        if verdict.auto_action != acs.AUTO_DISMISSED:
            return None, REASON_NOT_CLOSED_BY_CHECK
        if acs.file_is_advisory_package(finding, verdict, identity):
            if not finding.false_p:
                return None, REASON_NOT_FALSE_POSITIVE
            if acs.fp_ever_withdrawn(session, finding.id):
                return None, REASON_FP_WITHDRAWN
            return ACTION_REOPEN, None
        if acs.artifact_decides(verdict):
            return None, REASON_ALREADY_RECORDED
        if verdict.verdict not in acs.CHECKED_VERDICTS:
            # The result would be stored for a name verdict the content check no longer applies to.
            return None, REASON_VERDICT_NOT_CHECKED
        if acs.stored_artifact_compare(verdict) is not None and not acs.content_check_enabled():
            # Check off: only the identity could be written, and an earlier run already did (review F10).
            return None, REASON_ALREADY_RECORDED
        return ACTION_RELABEL, None

    def decide(self, session, finding, snapshot, memo=None):
        action, reason = self._action(session, finding)
        if memo is not None:
            memo.setdefault('actions', {})[finding.id] = action
        return action is not None, reason

    def sample_row(self, finding, memo=None):
        from services.artifact_identity import differing_identity
        identity = differing_identity(finding) or {}
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                'scanned_file': identity.get('file'), 'scanner_package': identity.get('scanner_package'),
                'action': ((memo or {}).get('actions') or {}).get(finding.id)}

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        actions = (memo or {}).get('actions') or {}
        return {ACTION_REOPEN: sum(1 for fid in eligible_ids if actions.get(fid) == ACTION_REOPEN),
                ACTION_RELABEL: sum(1 for fid in eligible_ids if actions.get(fid) == ACTION_RELABEL)}

    def metric_lines(self, metrics):
        return [
            ngettext('%(num)s closure would be reopened: its scanned file is the advisory package',
                     '%(num)s closures would be reopened: their scanned file is the advisory package',
                     (metrics or {}).get(ACTION_REOPEN, 0)),
            ngettext("%(num)s closure would keep its status and take its result from its scanned file's own comparison",
                     "%(num)s closures would keep their status and take their result from their scanned file's own comparison",
                     (metrics or {}).get(ACTION_RELABEL, 0)),
        ]

    def _content_context(self, session, ctx):
        """One content context per run, and only while the content check is on (otherwise no comparison)."""
        if 'content_ctx' not in ctx.memo:
            ctx.memo['content_ctx'] = (acs.ContentContext.build(session) if acs.content_check_enabled() else None)
        return ctx.memo['content_ctx']

    def apply(self, session, finding, snapshot, ctx):
        from services.finding_state_service import transition_finding_status
        from utils.audit import log_action
        action = (ctx.memo.get('actions') or {}).get(finding.id)
        if action is None:
            action, _reason = self._action(session, finding)
        verdict = _verdict(finding)
        suffix = f' Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}.'
        if action == ACTION_REOPEN:
            hit = acs.file_is_advisory_package(finding, verdict) or {}
            reason = (f"The scanned file {hit.get('file')} is {hit.get('package')}, a package the advisory names, in "
                      f"its vulnerable range; the content check had compared {hit.get('scanner_package')}, the "
                      f"scanner's name (ADV-28).")
            ok, error = transition_finding_status(
                session, finding.id, 'false_p', False, actor=acs._actor(), actor_email=acs.SYSTEM_ACTOR_EMAIL,
                actor_name=acs.SYSTEM_ACTOR_NAME, reason=reason, commit=False)
            if not ok:
                raise RuntimeError(f'finding #{finding.id}: {error}')
            verdict.auto_action, verdict.auto_action_at, verdict.auto_action_detail = (
                acs.AUTO_REOPENED, acs._now(), reason)
            ctx.stage(log_action('advisory_content_auto_reopened', target_type='finding', target_id=finding.id,
                                 detail=reason + suffix, actor=acs._actor(), session=session, commit=False))
            return f'{ACTION_REOPEN}:{finding.id}'
        if action != ACTION_RELABEL:
            raise RuntimeError(f'finding #{finding.id}: nothing to apply')
        content_ctx = self._content_context(session, ctx)
        previous = verdict.content_result
        if content_ctx is not None:
            result, evidence = acs.check_finding(content_ctx, finding, verdict)
            if acs.store_rechecked_content_result(verdict, result, evidence):
                outcome = f"The content result is now '{result}' (it was '{previous}')"
            else:
                # Nothing of the scanned file could be fetched: the old answer stands, the sweep tries again.
                outcome = (f"The content result stays '{previous}' (the scanned file could not be fetched; "
                           f"the daily sweep tries again, artifact_recheck_deferred)")
            written = True
        else:
            if acs.stored_artifact_compare(verdict) is not None:
                # Nothing to write with the check off: no relabel happened, so no audit row says one did.
                return f'{ACTION_RELABEL}:{finding.id}:{REASON_ALREADY_RECORDED}'
            written = self._identity_only(finding, verdict)
            outcome = f"The content result stays '{previous}' (the content check is off)"
        if not written:
            raise RuntimeError(f'finding #{finding.id}: no evidence to record')
        ctx.stage(log_action(
            'advisory_content_relabelled', target_type='finding', target_id=finding.id,
            detail=(f"Judged finding #{finding.id} by its scanned file, not the scanner's name. {outcome}; its "
                    f"status is unchanged here (ADV-28).{suffix}"),
            actor=acs._actor(), session=session, commit=False))
        return f'{ACTION_RELABEL}:{finding.id}'

    @staticmethod
    def _identity_only(finding, verdict):
        """With the content check off: the identity alone, no comparison (nothing is downloaded)."""
        items = list(verdict.content_evidence or [])
        artifact = acs._artifact_compare(None, finding, verdict, compare=False)
        if artifact is None or not any(isinstance(item, dict) and item.get('advisory_package') for item in items):
            return False
        verdict.content_evidence = [dict(item, artifact=artifact) if isinstance(item, dict) else item
                                    for item in items]
        return True

    def undo(self, session, finding, item, ctx):
        """A reopen: marked false positive again through ADV-13's path, unless anything decided about the finding
        since. A relabel's stored result is not taken back: it is what the scanned file says, and the status was never
        changed by it."""
        from services.false_positive_service import mark_false_positive
        from services.retro_service import decided_since
        from utils.audit import log_action
        ref = item.created_ref or ''
        if ref.startswith(f'{ACTION_RELABEL}:'):
            return True
        if not ref.startswith(f'{ACTION_REOPEN}:') or finding is None:
            return False
        verdict = _verdict(finding)
        if verdict is None or verdict.auto_action != acs.AUTO_REOPENED or finding.false_p:
            return False
        if decided_since(session, finding.id, item.applied_at):
            return False
        reason = f'Retroactive run #{ctx.run_id} of the content check identity pass undone by {ctx.admin_email}.'
        fp = mark_false_positive(
            finding.id, actor=acs._actor(), actor_email=acs.SYSTEM_ACTOR_EMAIL, actor_name=acs.SYSTEM_ACTOR_NAME,
            justification=reason, fp_name=f'Advisory content check: Finding #{finding.id}',
            note_prefix='Automatically marked as False Positive', commit=False)
        if not fp:
            raise RuntimeError(f'finding #{finding.id}: the false positive could not be created')
        verdict.auto_action, verdict.auto_action_at, verdict.auto_action_detail = (
            acs.AUTO_DISMISSED, acs._now(), reason)
        ctx.stage(log_action('advisory_content_reopen_undone', target_type='finding', target_id=finding.id,
                             detail=reason, actor=acs._actor(), session=session, commit=False))
        return True

    def after_commit(self, finding_ids):
        """The reopened findings' verdicts follow at once, and the issue sync runs for what changed."""
        from models import db
        from models.native import NativeFinding
        from services.advisory_verdict_service import recompute_advisory_verdicts
        from services.findings_service import FindingsService
        from utils.async_sync import trigger_finding_sync
        ids = sorted(set(finding_ids or []))
        open_ids = [fid for (fid,) in db.session.query(NativeFinding.id).filter(
            NativeFinding.id.in_(ids), FindingsService._robust_active_filter())] if ids else []
        if open_ids:
            recompute_advisory_verdicts(session=db.session, finding_ids=open_ids)
        for finding_id in open_ids:
            trigger_finding_sync(finding_id)

