"""PROD-05 review fixes (R1 to R5), the parts the review tests do not pin: what stays as it was.

Credentials: none. The only key-like value is the placeholder feed key of tests/ai_gateway_fake.py (the AI cases use
the included AI gateway as their provider, INT-06 K3 a).
"""
import os
import sys
import unittest
from datetime import timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_gate, licence_service as ls, licence_usage_service as usage
from tests.prod_05_support import Prod05Case, now
from tests.test_review_prod05_limits import _AiCase
from tests.test_prod_05_limits import _LimitsCase


class RenewedLicenceAndTheFeedAnswerTestCase(Prod05Case):
    """R2: a newer licence supersedes the 402 that was on record when it was installed; a 402 after it locks again."""

    def test_a_402_recorded_after_the_install_locks_the_installation_again(self):
        self.flag()
        self.put_in_state('inactive')
        self.install(licence_id='LIC-2026-0008', issued_at=now() + timedelta(seconds=1))
        self.assertIsNone(licence_gate.locked(self.db.session))
        self.unpaid()                                          # the service still answers 402 on the next run
        state = licence_gate.locked(self.db.session)
        self.assertIsNotNone(state)
        self.assertEqual(state['status'], ls.INACTIVE)

    def test_without_a_licence_installed_after_it_the_402_stands(self):
        self.flag()
        self.put_in_state('inactive')
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.INACTIVE)
        self.assertIsNotNone(licence_gate.locked(self.db.session))


class ResignedLicenceStaysUnchangedWhileItVerifiesTestCase(Prod05Case):
    """R3: the same licence is still `unchanged` when the installed file verifies (the daily renewal brings it)."""

    def test_the_same_licence_is_unchanged_while_it_verifies(self):
        from tests.intel_feed_support import LicenceBuilder
        from utils.audit import system_actor
        self.flag()
        builder = LicenceBuilder()
        self.install(builder)
        before = len(self.audits('intel_licence_installed'))
        result = ls.install_licence(builder.file(self.licence_signer), source='feed_service',
                                    actor=system_actor('t'))
        self.assertEqual(result.status, ls.UNCHANGED)
        self.assertEqual(len(self.audits('intel_licence_installed')), before)
        self.assertEqual(self.audits('intel_licence_renewed'), [])


class ExistingProjectsAreNeverCutOffTestCase(_LimitsCase):
    """R5, fail-safe: an installation with more Projects than the licence allows keeps them all, stays open, and may
    not create another."""

    def test_more_projects_than_the_limit_keep_the_installation_open_and_stop_new_ones(self):
        for index in range(5):
            self.new_project(f'old-{index}')
        self.db.session.commit()
        self.install(kind='trial', limits={'projects': 3})
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.ACTIVE)
        self.assertIsNone(licence_gate.locked(self.db.session))
        quota = usage.project_quota(self.db.session)
        self.assertEqual((quota.used, quota.limit), (5, 3))
        with self.assertRaises(usage.LicenceProjectLimit):
            usage.claim_project_slot(self.db.session, self.new_project('one-too-many'))
        self.db.session.rollback()
        self.assertEqual(self.project_names(), [f'old-{index}' for index in range(5)])
        self.assertEqual(usage.usage_summary(self.db.session)['projects']['used'], 5)

    def test_room_left_after_the_existing_projects_is_what_a_new_one_gets(self):
        for index in range(2):
            self.new_project(f'old-{index}')
        self.db.session.commit()
        self.install(limits={'projects': 3})
        usage.claim_project_slot(self.db.session, self.new_project('third'))
        self.db.session.commit()
        self.assertEqual(usage.project_quota(self.db.session).used, 3)
        with self.assertRaises(usage.LicenceProjectLimit):
            usage.claim_project_slot(self.db.session, self.new_project('fourth'))
        self.db.session.rollback()

    def test_a_project_is_not_counted_twice_by_a_second_claim(self):
        self.install(limits={'projects': 2})
        project = self.new_project('only')
        first = usage.claim_project_slot(self.db.session, project)
        again = usage.claim_project_slot(self.db.session, project)
        self.assertEqual(first.id, again.id)
        self.assertEqual(len(self.slots()), 1)

    def test_without_the_flag_nothing_is_read_or_written(self):
        for index in range(2):
            self.new_project(f'old-{index}')
        self.db.session.commit()
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.assertIsNone(usage.project_quota(self.db.session))
        self.assertIsNone(usage.claim_project_slot(self.db.session, self.new_project('new')))
        self.assertEqual(self.slots(), [])


class LicenceStopsAreNotFailuresTestCase(_AiCase):
    """R4 and R4b around the edges."""

    def test_a_counter_that_cannot_be_used_leaves_a_retakable_row_not_a_failed_one(self):
        from services.ai_review_service import (LICENCE_LIMIT_UNAVAILABLE_REASON, VERDICT_LICENCE_LIMIT,
                                                _review_one_batch_finding)
        self.flag()
        self.install(limits={'ai_reviews': {'count': 5, 'period': 'month'}})
        finding = self.finding_with_placeholder(self.hierarchy('Prod D'))
        with mock.patch('services.ai_review_service.requests.post') as post, \
                mock.patch.object(usage, 'reserve_ai_review', side_effect=usage.AiReviewLimitUnavailable()):
            outcome = _review_one_batch_finding(self.app, finding.id, 'Prod D')
        post.assert_not_called()
        self.assertEqual(outcome, 'skipped')
        last = self.reviews(finding.id)[-1]
        self.assertEqual((last.verdict, last.reasoning), (VERDICT_LICENCE_LIMIT, LICENCE_LIMIT_UNAVAILABLE_REASON))

    def test_the_licence_text_names_the_licence(self):
        from services.ai_review_service import LICENCE_LIMIT_REASON
        self.assertIn('licence', LICENCE_LIMIT_REASON)
        self.assertNotIn('project', LICENCE_LIMIT_REASON.lower())

    def test_a_project_that_opted_out_is_still_out_of_scope_not_a_licence_stop(self):
        from services.ai_review_service import _review_one_batch_finding
        self.flag()
        self.install(limits={'ai_reviews': {'count': 1, 'period': 'month'}})
        usage.reserve_ai_review(self.db.session).confirm()
        finding = self.finding_with_placeholder(self.hierarchy('Prod E'))
        with mock.patch('services.ai_review_service.finding_ai_scope_allows', return_value=False), \
                mock.patch('services.ai_review_service.requests.post'):
            _review_one_batch_finding(self.app, finding.id, 'Prod E')
        self.assertEqual(self.reviews(finding.id)[-1].verdict, 'scope_disabled')

    def test_without_the_flag_a_disabled_review_is_resolved_as_before(self):
        from services.ai_review_service import _review_one_batch_finding
        finding = self.finding_with_placeholder(self.hierarchy('Prod F'))
        with mock.patch('services.ai_review_service.should_trigger_ai_review', return_value=False), \
                mock.patch('services.ai_review_service.requests.post'):
            outcome = _review_one_batch_finding(self.app, finding.id, 'Prod F')
        self.assertEqual(outcome, 'skipped')
        self.assertEqual(self.reviews(finding.id)[-1].verdict, 'scope_disabled')


if __name__ == '__main__':
    unittest.main()
