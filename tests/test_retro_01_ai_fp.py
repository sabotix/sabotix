"""RETRO-01 part 2: close existing findings whose latest Auto-Triage review already meets the automatic FP gate.

- One decision, one mutation: the live path (`_maybe_auto_apply_false_positive`) and the retro kind both call
  `_auto_fp_refusal` and `_apply_auto_fp`; the gate itself is `get_auto_fp_gate_status`, now with a reason code on
  every refusal.
- A finding qualifies only through its latest Auto-Triage review, and only when: the gate passes under today's
  settings (cohort included), the review's job still has current evidence (no job or fingerprint = not current),
  no person marked the review incorrect, it never auto-applied before, and nothing decided or reopened the finding
  after the review. No age limit (K4).
- Apply marks the FP as the live path does (AI Review Bot, auto_applied, audit, issue sync); undo withdraws it and
  skips a finding a person changed since.
"""
import ast
import inspect
import json
import os
import sys
import textwrap
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

KIND = 'ai_false_positive'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class RetroAiFpTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            for uid, role in (('rfp_admin', 'admin'), ('rfp_person', 'user')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                db.session.add(user)
            portfolio = NativeProduct(name='RetroFpPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='retrofp-service', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Trivy Scan')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                              commit_hash='0f1e2d3c4b5a')
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id

    def setUp(self):
        from models import db, User
        from services import retro_service
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.service = retro_service
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'ai_review_job', 'ai_review',
                          'n_false_positive_finding', 'n_false_positive', 'n_finding_lifecycle_event', 'n_note',
                          'n_finding'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM audit_log WHERE action = 'ai_false_positive_auto_applied'"))
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key, value in (('AI_FP_AUTO_APPLY_ENABLED', '1'), ('AI_FP_CONFIDENCE_THRESHOLD', '0.95'),
                           ('AI_FP_MIN_ASSESSED_SAMPLES', '0'), ('AI_FP_MIN_PRECISION', '0')):
            self.settings.set(key, value)
        self.admin = db.session.get(User, 'rfp_admin')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _finding(self, severity='High', risk_level='medium', active=True, **extra):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=self.test_id, title=f'{severity} finding', severity=severity,
                                date=date.today(), active=active, false_p=False, duplicate=False, out_of_scope=False,
                                risk_accepted=False, risk_level=risk_level, file_path='pom.xml', line=1, **extra)
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def _review(self, finding, *, job=True, fingerprint=True, created_at=None, advisory_verdict='mismatch', **extra):
        from models.dashboard import AIReview
        from services import ai_review_jobs as jobs
        self._verdict_now(finding, advisory_verdict)
        values = dict(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                      verdict='flagged', assessment='false_positive', confidence=0.99,
                      evidence_quality='authoritative', reason_code='advisory_package_mismatch',
                      missing_evidence_json='[]', parse_mode='strict_json', machine_verified=True,
                      reasoning='The advisory names a different package.', model_used='model-a',
                      prompt_version='p1', created_at=created_at or _now() - timedelta(days=200))
        values.update(extra)
        review = AIReview(**values)
        self.db.session.add(review)
        self.db.session.flush()
        if job:
            jobs.enqueue(self.db.session, finding_id=finding.id, flow='AUTO_TRIAGE', review_id=review.id,
                         evidence_fingerprint=jobs.evidence_fingerprint(finding) if fingerprint else '',
                         commit=False)
        self.db.session.commit()
        return review

    def _verdict_now(self, finding, verdict):
        """The finding's advisory verdict row as the gate reads it today (ADV-22); None removes it."""
        from models.native import NativeFindingAdvisoryVerdict
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        if verdict is None:
            if row is not None:
                self.db.session.delete(row)
        elif row is None:
            self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, verdict=verdict))
        else:
            row.verdict = verdict
        self.db.session.flush()

    def _eligible(self, **finding_extra):
        finding = self._finding(**finding_extra)
        self._review(finding)
        return finding

    def _reasons(self, run):
        return json.loads(run.reasons_json or '{}')

    def _refreshed(self, model, pk):
        self.db.session.expire_all()
        return self.db.session.get(model, pk)

    def _apply(self, run):
        self.service.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        self.service.execute_apply(self.app, run.id)
        from models.retro import RetroRun
        return self._refreshed(RetroRun, run.id)

    # -- the shared core ----------------------------------------------------------------------------------------------

    def test_the_live_path_and_the_kind_share_one_decision_and_one_mutation(self):
        from services import ai_review_service, retro_ai_fp

        def called(fn):
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
            return {n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id
                    for n in ast.walk(tree) if isinstance(n, ast.Call)
                    and isinstance(n.func, (ast.Attribute, ast.Name))}

        live = called(ai_review_service._maybe_auto_apply_false_positive)
        self.assertLessEqual({'_auto_fp_refusal', '_apply_auto_fp'}, live)
        self.assertNotIn('mark_false_positive', live)
        self.assertIn('get_auto_fp_gate_status', called(ai_review_service._auto_fp_refusal))
        self.assertIn('_auto_fp_refusal', called(retro_ai_fp.AiFalsePositiveKind.decide))
        self.assertIn('_apply_auto_fp', called(retro_ai_fp.AiFalsePositiveKind.apply))

    def test_every_gate_refusal_has_a_reason_code(self):
        from services import ai_review_service
        tree = ast.parse(inspect.getsource(ai_review_service.get_auto_fp_gate_status))
        for node in ast.walk(tree):
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
                keys = {k.value for k in node.value.keys if isinstance(k, ast.Constant)}
                eligible = next(v for k, v in zip(node.value.keys, node.value.values)
                                if isinstance(k, ast.Constant) and k.value == 'eligible')
                if isinstance(eligible, ast.Constant) and eligible.value is False:
                    self.assertIn('reason_code', keys, ast.unparse(node)[:120])

    # -- who qualifies ------------------------------------------------------------------------------------------------

    def test_a_qualifying_review_of_any_age_is_eligible(self):
        finding = self._eligible()
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.candidate_count, run.eligible_count), (1, 1))
        self.assertEqual([row['id'] for row in json.loads(run.sample_json)], [finding.id])
        self.assertFalse(self._refreshed(type(finding), finding.id).false_p)   # preview changes nothing

    def test_each_disqualifier_has_its_reason(self):
        from models.native import NativeFindingLifecycleEvent
        self._eligible()
        low = self._finding(); self._review(low, confidence=0.9)
        urgent = self._finding(risk_level='urgent'); self._review(urgent)
        critical = self._finding(severity='Critical'); self._review(critical)
        no_job = self._finding(); self._review(no_job, job=False)
        no_print = self._finding(); self._review(no_print, fingerprint=False)
        changed = self._finding(); self._review(changed)
        changed.description = 'A rescan changed the evidence.'
        wrong = self._finding(); self._review(wrong, human_assessment='incorrect', assessed_by_email='x@test.com')
        once = self._finding(); self._review(once, auto_applied=True)
        reopened = self._finding(); self._review(reopened)
        self.db.session.add(NativeFindingLifecycleEvent(finding_id=reopened.id, event_type='reopened',
                                                        old_state='false_positive', new_state='active',
                                                        created_at=_now() - timedelta(days=1)))
        self.db.session.commit()
        run = self.service.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 1)
        self.assertEqual(self._reasons(run), {
            'low_confidence': 1, 'kev_or_urgent': 1, 'critical': 1, 'no_evidence_record': 2,
            'evidence_changed': 1, 'human_marked_incorrect': 1, 'already_auto_applied': 1,
            'decided_after_review': 1})

    def test_a_stamped_review_whose_verdict_changed_is_refused(self):
        """ADV-22: the stored stamp is not enough; today's verdict row must still say mismatch."""
        self._eligible()
        for verdict in ('match', 'undecided', 'no_local_advisory', 'insufficient_identity', None):
            finding = self._finding()
            self._review(finding, advisory_verdict=verdict)
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.eligible_count, self._reasons(run)), (1, {'advisory_verdict_changed': 5}))

    def test_apply_skips_a_finding_whose_verdict_changed_since_the_preview(self):
        """ADV-22: the settings fingerprint leaves advisory data out; apply decides again and refuses the item."""
        from models.native import NativeFinding
        finding = self._eligible()
        run = self.service.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 1)
        self._verdict_now(finding, 'match')
        self.db.session.commit()
        with patch('utils.async_sync.trigger_finding_sync'):
            run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count), (0, 1))
        self.assertEqual(run.items.one().reason_code, 'advisory_verdict_changed')
        self.assertFalse(self._refreshed(NativeFinding, finding.id).false_p)

    def test_only_the_latest_review_counts_and_only_open_findings(self):
        newer = self._finding()
        self._review(newer)
        self._review(newer, assessment='valid_finding', verdict='confirmed', created_at=_now() - timedelta(days=1))
        closed = self._finding(active=False)
        self._review(closed)
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.candidate_count, run.eligible_count), (0, 0))

    def test_the_cohort_must_be_authorised_now(self):
        self._eligible()
        self.settings.set('AI_FP_MIN_ASSESSED_SAMPLES', '5')
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.eligible_count, self._reasons(run)), (0, {'cohort_samples': 1}))

    def test_nothing_is_eligible_while_automatic_fp_is_off(self):
        self._eligible()
        self.settings.set('AI_FP_AUTO_APPLY_ENABLED', '0')
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.eligible_count, self._reasons(run)), (0, {'disabled': 1}))

    def test_a_threshold_change_after_the_preview_refuses_the_apply(self):
        self._eligible()
        run = self.service.preview(KIND, self.admin)
        self.settings.set('AI_FP_CONFIDENCE_THRESHOLD', '0.97')
        with self.assertRaises(self.service.RetroRefused) as caught:
            self.service.start_apply(run.id, self.admin, confirm_count=1)
        self.assertEqual(caught.exception.code, 'settings_changed')

    # -- apply and undo -----------------------------------------------------------------------------------------------

    def test_apply_marks_the_fp_as_the_live_path_does(self):
        from models import AuditLog
        from models.dashboard import AIReview
        from models.native import NativeFalsePositiveFinding, NativeFinding
        finding = self._eligible()
        review_id = self.db.session.query(AIReview.id).filter_by(finding_id=finding.id).scalar()
        run = self.service.preview(KIND, self.admin)
        with patch('utils.async_sync.trigger_finding_sync') as sync:
            run = self._apply(run)
        self.assertEqual((run.status, run.applied_count), ('applied', 1))
        finding = self._refreshed(NativeFinding, finding.id)
        self.assertTrue(finding.false_p)
        self.assertFalse(finding.active)
        self.assertTrue(self.db.session.get(AIReview, review_id).auto_applied)
        link = self.db.session.query(NativeFalsePositiveFinding).filter_by(finding_id=finding.id).one()
        self.assertEqual(run.items.one().created_ref, f'fp:{link.false_positive_id}')
        entry = self.db.session.query(AuditLog).filter_by(action='ai_false_positive_auto_applied').one()
        self.assertEqual((entry.actor_type, entry.user_name), ('system', 'AI Review Bot'))
        self.assertIn(f'retroactive run #{run.id}', entry.detail)
        self.assertIn('rfp_admin@test.com', entry.detail)
        sync.assert_called_once_with(finding.id)

    def test_apply_skips_a_finding_that_changed_since_the_preview(self):
        from models.native import NativeFinding
        finding = self._eligible()
        run = self.service.preview(KIND, self.admin)
        self.db.session.get(NativeFinding, finding.id).description = 'Rescanned after the preview.'
        self.db.session.commit()
        with patch('utils.async_sync.trigger_finding_sync'):
            run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count), (0, 1))
        self.assertEqual(run.items.one().reason_code, 'evidence_changed')
        self.assertFalse(self._refreshed(NativeFinding, finding.id).false_p)

    def test_apply_uses_the_live_gate(self):
        self._eligible()
        run = self.service.preview(KIND, self.admin)
        refused = {'eligible': False, 'reason_code': 'critical', 'reason': 'x'}
        with patch('services.ai_review_service.get_auto_fp_gate_status', return_value=refused), \
             patch('utils.async_sync.trigger_finding_sync'):
            run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count), (0, 1))

    def test_undo_withdraws_the_fp_and_leaves_what_a_person_changed(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        kept, withdrawn_by_person = self._eligible(), self._eligible()
        run = self.service.preview(KIND, self.admin)
        with patch('utils.async_sync.trigger_finding_sync'):
            run = self._apply(run)
        person = self.db.session.get(__import__('models').User, 'rfp_person')
        ok, _ = transition_finding_status(self.db.session, withdrawn_by_person.id, 'false_p', False,
                                          actor=human_actor(person), actor_email=person.email,
                                          actor_name=person.name, reason='Not a false positive.')
        self.assertTrue(ok)
        self.service.start_undo(run.id, self.admin)
        with patch('utils.async_sync.trigger_finding_sync'):
            self.service.execute_undo(self.app, run.id)
        from models.retro import RetroRun
        run = self._refreshed(RetroRun, run.id)
        self.assertEqual((run.status, run.undone_count, run.undo_skipped_count), ('undone', 1, 1))
        finding = self.db.session.get(NativeFinding, kept.id)
        self.assertEqual((finding.false_p, finding.active), (False, True))
        link = self.db.session.query(NativeFalsePositiveFinding).filter_by(finding_id=kept.id).one()
        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, link.false_positive_id).retired_at)

    # -- page ---------------------------------------------------------------------------------------------------------

    def test_the_page_offers_it(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'rfp_admin'
            sess['_fresh'] = True
        body = client.get('/config/retroactive-actions/').get_data(as_text=True)
        self.assertIn('data-retro-kind="ai_false_positive"', body)
        self.assertIn('AI false positives', body)


if __name__ == '__main__':
    unittest.main()
