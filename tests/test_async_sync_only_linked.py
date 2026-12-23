"""`trigger_finding_sync` stages a delivery obligation only for a finding with a linked tracker issue.

Without a link the sync has nothing to do, and bulk paths (the ADV-13 sweep, bulk false positive) call it once per
finding: every call used to open a thread, thousands of them for one sweep. Since INTG-02 part B a call stages an
obligation in the outbox (`services/issue_delivery_service.py`, destination `issue_tracker`) and starts no thread
at all; the minute job delivers it. The delivery itself is tests/test_intg_02_outbox_delivery.py's.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class TriggerFindingSyncTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)

    def _trigger(self, finding_id):
        from utils.async_sync import trigger_finding_sync
        with patch('threading.Thread') as thread:
            staged = trigger_finding_sync(finding_id)
        thread.assert_not_called()
        return staged

    def _obligations(self):
        from models.native import NativeLifecycleOutbox
        from services.issue_delivery_service import DESTINATION
        self.db.session.expire_all()
        return self.db.session.query(NativeLifecycleOutbox).filter_by(destination=DESTINATION).all()

    def test_no_link_no_obligation(self):
        self.assertFalse(self._trigger(4242))
        self.assertEqual(self._obligations(), [])

    def test_a_linked_finding_gets_its_obligation(self):
        from models.dashboard import IssueLink
        from services.issue_delivery_service import EVENT_SYNC
        self.db.session.add(IssueLink(finding_id=4243, tracker_type='gitlab', issue_number='7'))
        self.db.session.commit()
        self.assertTrue(self._trigger(4243))
        (row,) = self._obligations()
        self.assertEqual((row.event_type, row.aggregate_type, row.aggregate_id, row.status),
                         (EVENT_SYNC, 'finding', 4243, 'pending'))

    def test_a_link_the_caller_has_not_committed_yet_counts(self):
        from models.dashboard import IssueLink
        self.db.session.add(IssueLink(finding_id=4244, tracker_type='gitlab', issue_number='8'))
        self.db.session.flush()
        self.assertTrue(self._trigger(4244))
        self.db.session.commit()
        self.assertEqual([row.aggregate_id for row in self._obligations()], [4244])

    def test_every_call_is_its_own_obligation(self):
        """One row per call, coalesced at delivery: a change made while a delivery reads the state keeps its row."""
        from models.dashboard import IssueLink
        self.db.session.add(IssueLink(finding_id=4245, tracker_type='gitlab', issue_number='9'))
        self.db.session.commit()
        self.assertTrue(self._trigger(4245))
        self.assertTrue(self._trigger(4245))
        self.assertEqual(len(self._obligations()), 2)


if __name__ == '__main__':
    unittest.main()
