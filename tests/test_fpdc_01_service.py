"""FP-DECISION-CARD-01 part 1 — `fp_decision_service.apply_decision`: what one click on the decision card writes.

Plan: internal plan FP-DECISION-CARD-01 §3.4 (the mapping table) and §5 (risks). Per finding in scope the
card writes exactly what the three old paths wrote, so no precision or learning column stops being written: the false
positive (shared `mark_false_positive`), the identity answer (`human_action*`), the CPE label (`cpe_human_action*`) on
every included finding, the AI review's human assessment for admin and sec_admin only, and one decision audit row per
finding (`mark_false_positive` or `finding_kept_valid`). A non-person is refused; a KEV and urgent finding can be
closed by a person.

`FpdcCase` is shared with the other FP-DECISION-CARD-01 test files.
"""
import itertools
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_finding_card import CpeUiCase, evidence  # noqa: E402

GO_PKG = 'github.com/elastic/go-elasticsearch'
REASON = 'The client library does not carry the server code the CVE is about.'


class FpdcCase(CpeUiCase):
    """CpeUiCase's schema (cpe8-admin admin, cpe8-dev developer, cpe8-out no access) plus a viewer on the project, and
    helpers for the three checks: the identity candidate, the CPE result (CpeUiCase.finding) and an AI review."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import NativeAppUser, User, db
            from models.native import NativeProjectMember
            user = User(id='fpdc-viewer', name='fpdc-viewer', email='fpdc-viewer@example.com')
            user.role = 'user'
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name='fpdc', last_name='', username=user.id))
            db.session.add(NativeProjectMember(product_id=cls.project_id, user_id=user.id, access_level='viewer'))
            db.session.commit()
            db.session.remove()

    def tearDown(self):
        from sqlalchemy import text
        self.db.session.rollback()
        self.db.session.execute(text('TRUNCATE ai_review, n_vuln_intel CASCADE'))
        self.db.session.commit()
        self.settings.set('EXCLUDED_TYPES', '')
        super().tearDown()

    # -- the three checks --
    def candidate(self, finding, *, state='absent', packages=()):
        """Make the finding's identity check an ADV-19 cross-ecosystem candidate (stored status, as the sweep writes it)."""
        from models.native import NativeFindingAdvisoryVerdict as V
        self.db.session.query(V).filter_by(finding_id=finding.id).update({
            'advisory_packages': [{'ecosystem': 'Go', 'name': GO_PKG, 'canonical_ecosystem': 'Go'}],
            'named_package_status': {'reason': 'cross_ecosystem', 'state': state, 'cve': finding.cve,
                                     'packages': list(packages), 'finding_ids': [], 'ecosystems': ['Go']}})
        self.db.session.commit()

    def ai(self, finding, *, lean='fp', confidence=0.9, created=None):
        from models.dashboard import AIReview
        verdict, assessment = {'fp': ('flagged', 'false_positive'), 'valid': ('confirmed', 'true_positive'),
                               'none': ('needs_review', None)}[lean]
        review = AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          verdict=verdict, assessment=assessment, confidence=confidence,
                          reason_code='cpe_match_refuted' if lean == 'fp' else 'insufficient_evidence',
                          reasoning='The client does not include the server. Second sentence.',
                          created_at=created or datetime.now(timezone.utc) - timedelta(hours=2))
        self.db.session.add(review)
        self.db.session.commit()
        return review

    def jar(self):
        """One artifact: a (the clicked one), b and c refuted on the same product, d suspect; all four candidates."""
        a = self.finding('CVE-2026-94398')
        b = self.finding('CVE-2026-82294')
        c = self.finding('CVE-2026-82300')
        d = self.finding('CVE-2026-94397', result='suspect')
        for f in (a, b, c, d):
            self.candidate(f)
        return a, b, c, d

    # -- acting --
    def user(self, uid):
        from models import User
        return self.db.session.get(User, uid)

    def decide(self, finding_id, decision, *, scope='finding', reason=REASON, uid='cpe8-dev'):
        """What the route does: stage the decision and commit it with the primary's audit row."""
        from models.native import NativeFinding
        from services import fp_decision_service as fps
        from utils.audit import commit_audited_transaction, human_actor
        self.db.session.expire_all()
        finding = self.db.session.get(NativeFinding, finding_id)
        user = self.user(uid)
        dojo = self.app.config.get('FINDINGS_SERVICE') or self.app.config.get('DOJO_SERVICE')
        outcome = fps.apply_decision(self.db.session, finding, decision=decision, scope=scope, reason=reason,
                                     user=user, dojo_service=dojo)
        commit_audited_transaction(outcome['audit_action'], target_type='finding', target_id=finding_id,
                                   detail=outcome['audit_detail'], session=self.db.session, actor=human_actor(user))
        return outcome

    def audits(self, action, target=None):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        query = self.db.session.query(AuditLog).filter(AuditLog.action == action)
        if target is not None:
            query = query.filter(AuditLog.target_id == str(target))
        return query.order_by(AuditLog.id).all()

    def review(self, review_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        return self.db.session.get(AIReview, review_id)

    def assert_one_decision_row(self, finding_id, action):
        """Exactly one decision audit row for the finding, of `action`, and none of the other decision action."""
        other = 'finding_kept_valid' if action == 'mark_false_positive' else 'mark_false_positive'
        self.assertEqual(len(self.audits(action, finding_id)), 1, (finding_id, action))
        self.assertEqual(self.audits(other, finding_id), [], (finding_id, other))


class MarkFalsePositiveTestCase(FpdcCase):

    def test_this_finding_only_writes_every_record_of_the_three_paths_on_the_finding(self):
        a, b, c, d = self.jar()
        review = self.ai(a)
        outcome = self.decide(a.id, 'false_positive')
        self.assertEqual(outcome['closed'], [a.id])
        self.assertEqual(self.state(a.id), (True, False))
        row = self.verdict(a.id)
        self.assertEqual((row.human_action, row.human_action_by_id, row.human_action_notes),
                         ('cross_ecosystem_agree_fp', 'cpe8-dev', REASON))
        self.assertIsNotNone(row.human_action_at)
        self.assertEqual((row.cpe_human_action, row.cpe_human_action_by_id, row.cpe_human_action_notes),
                         ('agree_fp', 'cpe8-dev', REASON))
        self.assertIsNotNone(row.cpe_human_action_at)
        # A developer applies; only admin and sec_admin train the AI gate.
        self.assertIsNone(self.review(review.id).human_assessment)
        for sibling in (b, c, d):
            self.assertEqual(self.state(sibling.id), (False, True))
            self.assertIsNone(self.verdict(sibling.id).cpe_human_action)
            self.assertIsNone(self.verdict(sibling.id).human_action)
        self.assert_one_decision_row(a.id, 'mark_false_positive')
        self.assertEqual(len(self.audits('status_change', a.id)), 1)
        from services.false_positive_service import false_positive_bundle_in_force
        self.assertEqual(false_positive_bundle_in_force(self.db.session, a.id).name,
                         'Decision card FP: elasticsearch-rest-client 8.18.8')

    def test_this_artifact_as_admin_closes_the_included_set_labels_each_and_assesses_the_ai(self):
        a, b, c, d = self.jar()
        review = self.ai(a)
        outcome = self.decide(a.id, 'false_positive', scope='artifact', uid='cpe8-admin')
        self.assertEqual(outcome['closed'], [a.id, b.id, c.id])
        self.assertEqual([e['id'] for e in outcome['excluded']], [d.id])
        for closed in (a, b, c):
            with self.subTest(closed=closed.cve):
                self.assertEqual(self.state(closed.id), (True, False))
                row = self.verdict(closed.id)
                self.assertEqual((row.cpe_human_action, row.cpe_human_action_by_id), ('agree_fp', 'cpe8-admin'))
                self.assertEqual(row.human_action, 'cross_ecosystem_agree_fp')
                self.assert_one_decision_row(closed.id, 'mark_false_positive')
                self.assertEqual(len(self.audits('status_change', closed.id)), 1)
        self.assertEqual(self.state(d.id), (False, True))
        self.assertIsNone(self.verdict(d.id).cpe_human_action)
        self.assertEqual(self.audits('mark_false_positive', d.id), [])
        r = self.review(review.id)
        self.assertEqual((r.human_assessment, r.assessed_by_email, r.assessment_note),
                         ('correct', 'cpe8-admin@example.com', REASON))
        self.assertIsNotNone(r.assessed_at)
        detail = self.audits('mark_false_positive', a.id)[0].detail
        self.assertIn('scope=artifact', detail)
        self.assertIn(f'#{d.id} CVE-2026-94397 (suspect: own_result)', detail)
        self.assertIn('identity=agree', detail)
        self.assertIn('cpe=agree', detail)
        self.assertIn('ai=agree(90%)', detail)

    def test_the_artifact_scope_leaves_out_a_sibling_blocked_by_adv09(self):
        a, b, c, d = self.jar()
        self.candidate(b, state='affected_untracked',
                       packages=[{'ecosystem': 'Go', 'name': GO_PKG, 'version': '8.0.0', 'affected': True}])
        outcome = self.decide(a.id, 'false_positive', scope='artifact')
        self.assertEqual(outcome['closed'], [a.id, c.id])
        self.assertIn((b.id, 'only_record'), [(e['id'], e['reason']) for e in outcome['excluded']])
        self.assertEqual(self.state(b.id), (False, True))
        self.assertIsNone(self.verdict(b.id).cpe_human_action)
        self.assertIsNone(self.verdict(b.id).human_action)
        self.assertEqual(self.audits('mark_false_positive', b.id), [])
        self.assertIn(f'#{b.id} {b.cve} (refuted: only_record)', self.audits('mark_false_positive', a.id)[0].detail)

    def test_the_fp_goes_through_the_shared_path_without_committing(self):
        from unittest import mock
        from services import false_positive_service
        a, b, c, _ = self.jar()
        with mock.patch.object(false_positive_service, 'mark_false_positive',
                               wraps=false_positive_service.mark_false_positive) as spy:
            self.decide(a.id, 'false_positive', scope='artifact')
        self.assertEqual([call.args[0] for call in spy.call_args_list], [a.id, b.id, c.id])
        self.assertTrue(all(call.kwargs['commit'] is False for call in spy.call_args_list))


class KeepValidTestCase(FpdcCase):

    def test_this_finding_only_records_the_disagreements_and_one_kept_valid_row(self):
        a, b, c, _ = self.jar()
        review = self.ai(a)
        outcome = self.decide(a.id, 'valid')
        self.assertEqual(outcome['closed'], [])
        self.assertEqual(self.state(a.id), (False, True))
        row = self.verdict(a.id)
        self.assertEqual((row.human_action, row.human_action_notes), ('cross_ecosystem_disagree', REASON))
        self.assertEqual((row.cpe_human_action, row.cpe_human_action_notes), ('disagree', REASON))
        self.assertIsNone(self.review(review.id).human_assessment)      # developer
        for sibling in (b, c):
            self.assertIsNone(self.verdict(sibling.id).cpe_human_action)
        self.assert_one_decision_row(a.id, 'finding_kept_valid')
        self.assertEqual(self.audits('status_change', a.id), [])
        # The card's own action names only: the per-check names are for the per-check routes.
        for action in ('advisory_cross_ecosystem_disagree', 'cpe_check_feedback', 'advisory_verdict_disagree'):
            self.assertEqual(self.audits(action), [], action)

    def test_this_artifact_as_admin_labels_every_included_finding_disagree_and_the_ai_incorrect(self):
        a, b, c, d = self.jar()
        review = self.ai(a)
        self.decide(a.id, 'valid', scope='artifact', uid='cpe8-admin')
        for f in (a, b, c):
            with self.subTest(f=f.cve):
                self.assertEqual(self.state(f.id), (False, True))
                row = self.verdict(f.id)
                self.assertEqual((row.cpe_human_action, row.human_action), ('disagree', 'cross_ecosystem_disagree'))
                self.assert_one_decision_row(f.id, 'finding_kept_valid')
        self.assertIsNone(self.verdict(d.id).cpe_human_action)
        self.assertEqual(self.audits('finding_kept_valid', d.id), [])
        self.assertEqual(self.review(review.id).human_assessment, 'incorrect')

    def test_a_developers_valid_answers_the_ai_recommendation_through_its_audit_row(self):
        from services import fp_decision_service as fps
        a = self.finding('CVE-2026-90100', result=None)
        self.ai(a)
        self.decide(a.id, 'valid')
        checks = fps.checks_for(self.db.session, a)
        self.assertEqual(fps.answerable(checks), [])
        # A newer AI recommendation asks again.
        self.ai(a, created=datetime.now(timezone.utc) + timedelta(minutes=5))
        self.assertEqual([c['kind'] for c in fps.answerable(fps.checks_for(self.db.session, a))], ['ai'])


class RefusalTestCase(FpdcCase):

    def test_a_system_actor_a_token_or_nobody_is_refused_and_nothing_is_written(self):
        from services import fp_decision_service as fps
        from utils.audit import api_token_actor, system_actor
        from types import SimpleNamespace
        a, *_ = self.jar()
        for actor in (system_actor('cross_ecosystem_fp_rule'), api_token_actor(SimpleNamespace(id=7, name='ci')), None,
                      'cpe8-dev@example.com'):
            with self.subTest(actor=repr(actor)[:40]):
                with self.assertRaises(fps.NotAHumanDecision):
                    fps.apply_decision(self.db.session, a, decision='false_positive', scope='finding',
                                       reason=REASON, user=actor)
                self.db.session.rollback()
        self.assertEqual(self.state(a.id), (False, True))
        self.assertIsNone(self.verdict(a.id).cpe_human_action)
        self.assertEqual(self.audits('mark_false_positive'), [])

    def test_a_kev_and_urgent_finding_is_closed_by_a_person(self):
        from models.native import NativeFinding, NativeVulnIntel
        from services.threat_intel_service import kev_or_urgent_blocker
        a, *_ = self.jar()
        self.db.session.add(NativeVulnIntel(cve=a.cve, kev_listed=True))
        self.db.session.query(NativeFinding).filter_by(id=a.id).update({'risk_level': 'Urgent'})
        self.db.session.commit()
        self.assertIsNotNone(kev_or_urgent_blocker(self.db.session.get(NativeFinding, a.id), session=self.db.session))
        self.decide(a.id, 'false_positive', uid='cpe8-dev')
        self.assertEqual(self.state(a.id), (True, False))
        self.assert_one_decision_row(a.id, 'mark_false_positive')

    def test_no_second_label_on_an_already_decided_row(self):
        from models.native import NativeFindingAdvisoryVerdict as V
        a, b, c, _ = self.jar()
        self.db.session.query(V).filter_by(finding_id=b.id).update({'cpe_human_action': 'disagree',
                                                                     'cpe_human_action_by_id': 'cpe8-dev2'})
        self.db.session.commit()
        outcome = self.decide(a.id, 'false_positive', scope='artifact')
        self.assertEqual(outcome['closed'], [a.id, c.id])
        self.assertEqual((self.verdict(b.id).cpe_human_action, self.verdict(b.id).cpe_human_action_by_id),
                         ('disagree', 'cpe8-dev2'))
        self.assertEqual(self.state(b.id), (False, True))

    def test_the_artifact_scope_is_refused_when_the_set_is_only_this_finding(self):
        from services import fp_decision_service as fps
        lone = self.finding('CVE-2026-90200', component='lone-lib')
        with self.assertRaises(fps.DecisionRefused):
            self.decide(lone.id, 'false_positive', scope='artifact')
        self.db.session.rollback()
        self.assertEqual(self.state(lone.id), (False, True))

    def test_the_adv09_case_withholds_the_false_positive_and_records_agree_keep_open(self):
        from services import fp_decision_service as fps
        a = self.finding('CVE-2026-90300', component='adv09-lib')
        self.candidate(a, state='affected_untracked',
                       packages=[{'ecosystem': 'Go', 'name': GO_PKG, 'version': '8.0.0', 'affected': True}])
        review = self.ai(a)
        with self.assertRaises(fps.DecisionRefused):
            self.decide(a.id, 'false_positive', uid='cpe8-admin')
        self.db.session.rollback()
        self.assertEqual(self.state(a.id), (False, True))
        self.decide(a.id, 'valid', uid='cpe8-admin')
        row = self.verdict(a.id)
        self.assertEqual(row.human_action, 'cross_ecosystem_agree_keep_open')
        self.assertEqual(row.cpe_human_action, 'agree_keep_open')
        # The person did not say the AI was wrong: no calibration label.
        self.assertIsNone(self.review(review.id).human_assessment)
        self.assert_one_decision_row(a.id, 'finding_kept_valid')
        self.assertIn('ADV-09', self.audits('finding_kept_valid', a.id)[0].detail)

    def test_a_mismatch_is_answered_as_the_triage_route_answers_it(self):
        from models.native import NativeFindingAdvisoryVerdict as V
        a = self.finding('CVE-2026-90400', component='mm-lib', verdict='mismatch', result=None,
                         advisory_packages=[{'name': 'org.other:server'}])
        b = self.finding('CVE-2026-90401', component='mm-lib2', verdict='mismatch', result=None,
                         advisory_packages=[{'name': 'org.other:server'}])
        for f in (a, b):
            self.db.session.query(V).filter_by(finding_id=f.id).update(
                {'named_package_status': {'state': 'absent', 'packages': [], 'finding_ids': []}})
        self.db.session.commit()
        self.decide(a.id, 'false_positive')
        self.assertEqual(self.verdict(a.id).human_action, 'dismiss_fp')
        self.decide(b.id, 'valid')
        self.assertEqual((self.verdict(b.id).human_action, self.verdict(b.id).human_action_notes),
                         ('disagree', REASON))


class CheckMixTestCase(FpdcCase):
    """Both actions over every combination of present and absent checks: each present check gets its column, each
    absent one nothing, one decision row per finding; with no check at all the decision is refused."""

    def test_every_combination(self):
        from services import fp_decision_service as fps
        n = 0
        for identity, cpe, ai, decision in itertools.product((True, False), (True, False), (True, False),
                                                             ('false_positive', 'valid')):
            n += 1
            with self.subTest(identity=identity, cpe=cpe, ai=ai, decision=decision):
                f = self.finding(f'CVE-2026-{91000 + n}', component=f'mix-{n}',
                                 result='refuted' if cpe else None)
                if identity:
                    self.candidate(f)
                review = self.ai(f) if ai else None
                if not (identity or cpe or ai):
                    with self.assertRaises(fps.DecisionRefused):
                        self.decide(f.id, decision, uid='cpe8-admin')
                    self.db.session.rollback()
                    self.assertEqual(self.audits('mark_false_positive', f.id), [])
                    self.assertEqual(self.audits('finding_kept_valid', f.id), [])
                    continue
                self.decide(f.id, decision, uid='cpe8-admin')
                fp = decision == 'false_positive'
                row = self.verdict(f.id)
                self.assertEqual(self.state(f.id), (True, False) if fp else (False, True))
                self.assertEqual(row.human_action, ('cross_ecosystem_agree_fp' if fp else 'cross_ecosystem_disagree')
                                 if identity else None)
                self.assertEqual(row.cpe_human_action, ('agree_fp' if fp else 'disagree') if cpe else None)
                if ai:
                    self.assertEqual(self.review(review.id).human_assessment, 'correct' if fp else 'incorrect')
                self.assert_one_decision_row(f.id, 'mark_false_positive' if fp else 'finding_kept_valid')

    def test_the_ai_saying_valid_is_recorded_incorrect_when_a_person_marks_false_positive(self):
        a = self.finding('CVE-2026-92001', component='disagree-lib')
        self.candidate(a)
        review = self.ai(a, lean='valid', confidence=0.72)
        self.decide(a.id, 'false_positive', uid='cpe8-admin')
        self.assertEqual(self.review(review.id).human_assessment, 'incorrect')
        b = self.finding('CVE-2026-92002', component='disagree-lib2')
        review_b = self.ai(b, lean='valid', confidence=0.72)
        self.decide(b.id, 'valid', uid='cpe8-admin')
        self.assertEqual(self.review(review_b.id).human_assessment, 'correct')


if __name__ == '__main__':
    unittest.main()
