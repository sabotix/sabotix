"""The audit action for an AI review must say what the AI concluded.

Dev event #29205: a batch review flagged finding #230826 as a likely false
positive, auto-apply was off so nothing was reverted, and the row was written
as `ai_review_agree` with the detail "Verdict: flagged." Every verdict that was
not reverted, overridden or needs_review fell through to "agree".
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class AiReviewAuditActionTestCase(unittest.TestCase):

    def _action(self, verdict, *, reverted=False, overridden=False):
        from services.ai_review_service import _log_ai_audit
        with patch('utils.audit.log_action') as log_action:
            _log_ai_audit(230826, verdict, 'reason', reverted, 'system@batch-review',
                          overridden=overridden)
        return log_action.call_args.args[0]

    def test_a_flag_nobody_acted_on_is_logged_as_flagged_not_agree(self):
        self.assertEqual(self._action('flagged'), 'ai_review_flagged')
        self.assertEqual(self._action('disagree'), 'ai_review_flagged')

    def test_confirmed_is_still_agree(self):
        self.assertEqual(self._action('confirmed'), 'ai_review_agree')

    def test_revert_override_and_needs_review_keep_their_actions(self):
        self.assertEqual(self._action('flagged', reverted=True), 'ai_review_revert')
        self.assertEqual(self._action('flagged', overridden=True), 'ai_review_override')
        self.assertEqual(self._action('needs_review'), 'ai_review_needs_review')

    def test_siem_gives_flagged_its_own_event_id(self):
        from services.siem_service import AUDIT_EVENT_IDS
        self.assertEqual(AUDIT_EVENT_IDS['ai_review_flagged'], '3004')
        self.assertNotEqual(AUDIT_EVENT_IDS['ai_review_flagged'],
                            AUDIT_EVENT_IDS['ai_review_agree'])


if __name__ == '__main__':
    unittest.main()
