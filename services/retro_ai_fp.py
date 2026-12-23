"""RETRO-01 part 2: the AI false positive decision, applied to findings reviewed before it was turned on.

The live path marks a finding false positive the moment its Auto-Triage review lands, and never again. This kind
asks the same question of every open finding's *latest* Auto-Triage review, through the live path's own
`_auto_fp_refusal` (job link, open state, current evidence, the full gate under today's settings) and marks it
through the live path's own `_apply_auto_fp`. On top of that, a past review qualifies only when:

- its job recorded an evidence fingerprint (a review with no job or fingerprint is unknown, and unknown is not
  current -- `evidence_still_current` says the same);
- no person marked it incorrect, and it never auto-applied before (a finding a person reopened after an automatic
  FP is not closed again);
- nothing decided or reopened the finding after the review started (a false positive, risk acceptance or reopening
  lifecycle event, whoever made it).

The gate reads the finding's advisory verdict as it stands at decide time (ADV-22), not the review's stored stamp
alone, and apply decides every item again. That is why the settings fingerprint leaves advisory data out: a verdict
that changes between preview and apply refuses that item (`advisory_verdict_changed`) instead of staling the run.
The same holds for ADV-09's named-package status (ADV-24, `risk_would_be_untracked`).

There is no age limit (K4, user 2026-09-30): the evidence check decides.
"""
from flask import current_app
from flask_babel import lazy_gettext
from sqlalchemy import and_, func

from models.dashboard import AIReview, AIReviewJob
from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding
from services.retro_service import decided_since

SETTINGS_KEYS = ('AI_FP_AUTO_APPLY_ENABLED', 'AI_FP_CONFIDENCE_THRESHOLD', 'AI_FP_MIN_ASSESSED_SAMPLES',
                 'AI_FP_MIN_PRECISION')
REASON_LABELS = {
    # This kind's own conditions.
    'no_review': lazy_gettext('No Auto-Triage review'),
    'already_auto_applied': lazy_gettext('Already closed automatically once'),
    'human_marked_incorrect': lazy_gettext('A person marked the review incorrect'),
    'no_evidence_record': lazy_gettext('Review has no recorded evidence to compare'),
    'decided_after_review': lazy_gettext('Decided or reopened after the review'),
    # `_auto_fp_refusal`.
    'job_mismatch': lazy_gettext('Review has no matching job'),
    'not_open': lazy_gettext('Finding is no longer open'),
    'evidence_changed': lazy_gettext('Evidence changed since the review'),
    # `get_auto_fp_gate_status`.
    'disabled': lazy_gettext('Automatic false positives are off'),
    'not_auto_triage': lazy_gettext('Not an Auto-Triage review'),
    'not_active': lazy_gettext('Finding is no longer active'),
    'verified_by_person': lazy_gettext('A person verified the finding'),
    'not_false_positive': lazy_gettext('Assessment is not false positive'),
    'not_fp_verdict': lazy_gettext('Verdict is not a false positive recommendation'),
    'not_strict_json': lazy_gettext('Model answer was not strict JSON'),
    'not_machine_verified': lazy_gettext('No machine-verified package mismatch'),
    'not_authoritative': lazy_gettext('Evidence is not authoritative'),
    'wrong_reason_code': lazy_gettext('Reason is not an advisory package mismatch'),
    'advisory_verdict_changed': lazy_gettext('Advisory verdict is no longer a package mismatch'),
    'risk_would_be_untracked': lazy_gettext("Finding is the CVE's only record in its test"),
    'missing_evidence': lazy_gettext('Required evidence is missing'),
    'low_confidence': lazy_gettext('Confidence below the threshold'),
    'kev_or_urgent': lazy_gettext('KEV or urgent'),
    'unscored': lazy_gettext('No risk level yet'),
    'stale_score': lazy_gettext('Risk score older than the threat intel'),
    'threat_intel_blocked': lazy_gettext('Blocked by threat intel policy'),
    'critical': lazy_gettext('Critical severity'),
    'advisory_content_carries_code': lazy_gettext("Artifact carries the advisory package's code"),
    'cohort_incomplete': lazy_gettext('Calibration cohort incomplete'),
    'cohort_samples': lazy_gettext('Cohort has too few assessed samples'),
    'cohort_precision': lazy_gettext('Cohort precision below the minimum'),
    # CPE-02 part 11: the gate's last refusal.
    'package_confirmed': lazy_gettext('A package-level match confirms the CVE for this package'),
}


class _Snapshot(dict):
    """The preview's settings, read like SettingsService: a key that was unset reads as the caller's default."""

    def get(self, key, default=None):
        value = super().get(key)
        return default if value is None else value


def latest_review(session, finding_id):
    return (session.query(AIReview)
            .filter(AIReview.finding_id == finding_id, AIReview.status_type == 'AUTO_TRIAGE')
            .order_by(AIReview.created_at.desc(), AIReview.id.desc()).first())


def _review_job(session, review):
    return (session.query(AIReviewJob)
            .filter(AIReviewJob.review_id == review.id, AIReviewJob.flow == 'AUTO_TRIAGE')
            .order_by(AIReviewJob.id.desc()).first())


def _naive(value):
    return value.replace(tzinfo=None) if value is not None and value.tzinfo else value


class AiFalsePositiveKind:
    key = 'ai_false_positive'
    settings_keys = SETTINGS_KEYS
    system_actor_name = 'AI Review Bot'

    def title(self):
        return lazy_gettext('AI false positives')

    def live_mode(self):
        return lazy_gettext('Live: new reviews only')

    def reason_label(self, code):
        return REASON_LABELS.get(code, code)

    def fingerprint_extra(self, session):
        """Which calibration cohorts authorise automatic FPs now: a new human assessment can move one, and the
        admin applies the set the preview saw."""
        from services.ai_review_service import get_auto_fp_gate_overview
        overview = get_auto_fp_gate_overview(current_app.config.get('SETTINGS_SERVICE'))
        return sorted([sorted(row['cohort'].items(), key=lambda kv: kv[0]), row['verdict']]
                      for row in overview['cohorts'])

    def candidates(self, session, snapshot):
        """Robust-active findings whose latest Auto-Triage review assessed them false positive."""
        from services.findings_service import FindingsService
        ranked = (session.query(AIReview.finding_id.label('finding_id'), AIReview.assessment.label('assessment'),
                                func.row_number().over(partition_by=AIReview.finding_id,
                                                       order_by=(AIReview.created_at.desc(), AIReview.id.desc()))
                                .label('rank'))
                  .filter(AIReview.status_type == 'AUTO_TRIAGE').subquery())
        rows = (session.query(NativeFinding.id)
                .join(ranked, and_(ranked.c.finding_id == NativeFinding.id, ranked.c.rank == 1))
                .filter(ranked.c.assessment == 'false_positive', FindingsService._robust_active_filter())
                .order_by(NativeFinding.id))
        return [finding_id for (finding_id,) in rows]

    def decide(self, session, finding, snapshot):
        from services.ai_review_service import _auto_fp_refusal
        review = latest_review(session, finding.id)
        if review is None:
            return False, 'no_review'
        if review.auto_applied:
            return False, 'already_auto_applied'
        if review.human_assessment == 'incorrect':
            return False, 'human_marked_incorrect'
        job = _review_job(session, review)
        if job is None or not job.evidence_fingerprint:
            return False, 'no_evidence_record'
        if decided_since(session, finding.id, _naive(review.created_at)):
            return False, 'decided_after_review'
        refusal = _auto_fp_refusal(session, finding, review, job, _Snapshot(snapshot))
        if refusal:
            return False, refusal['reason_code']
        return True, None

    def sample_row(self, finding):
        from models import db
        review = latest_review(db.session, finding.id)
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                'confidence': review.confidence if review else None,
                'reviewed_at': review.created_at.strftime('%Y-%m-%d') if review and review.created_at else None}

    def apply(self, session, finding, snapshot, ctx):
        from services.ai_review_service import _apply_auto_fp
        applied = _apply_auto_fp(session, current_app.config.get('DOJO_SERVICE'), finding,
                                 latest_review(session, finding.id),
                                 detail_suffix=f' Applied by retroactive run #{ctx.run_id}, started by '
                                               f'{ctx.admin_email}.')
        if applied is None:
            raise RuntimeError(f'finding #{finding.id}: the false positive could not be created')
        fp, entry = applied
        ctx.stage(entry)
        return f'fp:{fp.id}'

    def undo(self, session, finding, item, ctx):
        """Withdraw the FP this run created, unless anything happened to the finding after it (a person withdrew
        it, reopened it, or decided again): then it is theirs."""
        from services.finding_state_service import transition_finding_status
        if finding is None or not finding.false_p or not (item.created_ref or '').startswith('fp:'):
            return False
        fp_id = int(item.created_ref.split(':', 1)[1])
        live = (session.query(NativeFalsePositiveFinding.false_positive_id)
                .join(NativeFalsePositive, NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
                .filter(NativeFalsePositiveFinding.finding_id == finding.id,
                        NativeFalsePositiveFinding.false_positive_id == fp_id,
                        NativeFalsePositive.retired_at.is_(None)).first())
        if live is None or decided_since(session, finding.id, item.applied_at, except_ref=item.created_ref):
            return False
        ok, error = transition_finding_status(
            session, finding.id, 'false_p', False, actor=ctx.actor, actor_email='ai-review@secops.local',
            actor_name='AI-Review-Bot', reason=f'Retroactive run #{ctx.run_id} undone by {ctx.admin_email}.',
            commit=False)
        if not ok:
            raise RuntimeError(f'finding #{finding.id}: {error}')
        return True

    def after_commit(self, finding_ids):
        """The live path's issue sync, per changed finding (a thread only for findings with a linked issue)."""
        from utils.async_sync import trigger_finding_sync
        for finding_id in finding_ids:
            trigger_finding_sync(finding_id)
