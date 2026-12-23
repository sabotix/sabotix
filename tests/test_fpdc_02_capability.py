"""FP-DECISION-CARD-01 part 2 — `ActionCapabilityService.can_finding_decide` and `can_finding_decide_fp`.

Plan: internal plan FP-DECISION-CARD-01 §3.8. The two decisions are composed of today's checks (developer
and up on the project, admin and sec_admin always, not excluded by policy, not already a false positive), an open
finding, at least one check that leans false positive and that no person answered; "Mark false positive" adds the
identity check's ADV-09 rule. The card and the route ask the same two calls, so what is shown is what is accepted.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_fpdc_01_service import GO_PKG, REASON, FpdcCase  # noqa: E402


class CapabilityTestCase(FpdcCase):

    def caps(self, finding, uid):
        from models.native import NativeFinding
        from services.action_capability_service import ActionCapabilityService as Caps
        self.db.session.expire_all()
        native = self.db.session.get(NativeFinding, finding.id)
        user = self.user(uid)
        return (Caps.can_finding_decide(self.db.session, user, native),
                Caps.can_finding_decide_fp(self.db.session, user, native))

    def test_who_may_decide(self):
        a, *_ = self.jar()
        for uid in ('cpe8-dev', 'cpe8-admin'):
            decide, decide_fp = self.caps(a, uid)
            self.assertTrue(decide, uid)
            self.assertTrue(decide_fp, uid)
        for uid in ('fpdc-viewer', 'cpe8-out'):
            decide, decide_fp = self.caps(a, uid)
            self.assertFalse(decide, uid)
            self.assertFalse(decide.permitted, uid)
            self.assertEqual(decide.reason_code, 'insufficient_role')
            self.assertEqual(decide.reason, 'Developer access is required to decide.')
            self.assertFalse(decide_fp, uid)

    def test_an_excluded_project_is_refused_even_for_an_admin(self):
        a, *_ = self.jar()
        self.settings.set('EXCLUDED_TYPES', 'cpe8-portfolio')
        decide, decide_fp = self.caps(a, 'cpe8-admin')
        self.assertFalse(decide)
        self.assertTrue(decide.permitted)
        self.assertEqual(decide.reason_code, 'project_excluded')
        self.assertFalse(decide_fp)

    def test_nothing_to_decide(self):
        plain = self.finding('CVE-2026-94001', component='plain', result=None)
        decide, _ = self.caps(plain, 'cpe8-admin')
        self.assertEqual(decide.reason_code, 'nothing_to_decide')
        suspect = self.finding('CVE-2026-94002', component='suspect', result='suspect')
        self.assertEqual(self.caps(suspect, 'cpe8-admin')[0].reason_code, 'nothing_to_decide')
        answered = self.finding('CVE-2026-94003', component='answered', human='disagree', human_by='cpe8-dev')
        self.assertEqual(self.caps(answered, 'cpe8-admin')[0].reason_code, 'nothing_to_decide')
        closed = self.finding('CVE-2026-94004', component='closed', open_=False)
        self.assertEqual(self.caps(closed, 'cpe8-admin')[0].reason_code, 'already_false_positive')

    def test_k1s_switch_off_leaves_the_cpe_check_nothing_to_offer(self):
        from services import cpe_check_service as ccs
        only_cpe = self.finding('CVE-2026-94005', component='k1')
        with mock.patch.object(ccs, 'MANUAL_FP_SUGGESTION', False):
            self.assertEqual(self.caps(only_cpe, 'cpe8-admin')[0].reason_code, 'nothing_to_decide')

    def test_the_adv09_rule_refuses_only_the_false_positive(self):
        a = self.finding('CVE-2026-94100', component='adv09-lib')
        self.candidate(a, state='affected_untracked',
                       packages=[{'ecosystem': 'Go', 'name': GO_PKG, 'version': '8.0.0', 'affected': True}])
        decide, decide_fp = self.caps(a, 'cpe8-dev')
        self.assertTrue(decide)
        self.assertFalse(decide_fp)
        self.assertEqual(decide_fp.reason_code, 'risk_would_be_untracked')
        self.assertIn(GO_PKG, decide_fp.reason)

    def test_the_card_and_the_route_ask_the_same_decision(self):
        from services.action_capability_service import ActionCapabilityService as Caps, CapabilityDecision
        a, *_ = self.jar()
        refusal = CapabilityDecision('finding.decide_fp', False, True, False, 'risk_would_be_untracked',
                                     'Refused by the test.')
        with mock.patch.object(Caps, 'can_finding_decide_fp', return_value=refusal) as spy:
            html = self.page(a.id, uid='cpe8-dev')
            self.assertNotIn('data-fpdc-mark', html)
            self.assertIn('Refused by the test.', html)
            self.login('cpe8-dev').post(f'/finding/{a.id}/decision',
                                        data={'decision': 'false_positive', 'scope': 'finding', 'reason': REASON})
        self.assertGreaterEqual(spy.call_count, 2)
        self.assertEqual(self.state(a.id), (False, True))
        self.assertEqual(self.audits('mark_false_positive'), [])


if __name__ == '__main__':
    unittest.main()
