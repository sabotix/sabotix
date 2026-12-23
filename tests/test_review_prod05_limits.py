"""Review of PROD-05 (branch cloud/prod-05-trial-licence): findings about the Project ledger and the AI review counter.

Each test here fails on the reviewed commit and passes once its finding is fixed. They only read production code.
See cloud/review-prod05/REPORT.md for the findings. No credentials are used: the only key-like value is the placeholder
feed key of tests/ai_gateway_fake.py (INT-06 K3 a: the AI gateway is the provider the licence's limit counts).
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_usage_service as usage
from tests.prod_05_support import Prod05Case, now
from tests.test_prod_05_limits import _LimitsCase


class _AiCase(Prod05Case):
    """An installation whose only AI provider is the included AI gateway (switched on, its notice accepted, the
    placeholder feed key of tests/ai_gateway_fake.py; nothing is ever sent to it here) and a finding waiting for its
    review. Since INT-06 K3 a the licence's AI review limit counts and stops only the gateway's reviews, so these cases
    need the gateway as the provider (with the customer's own key the limit does not apply)."""

    GATEWAY_SETTINGS = ('AI_REVIEW_ENABLED', 'OPENROUTER_ENABLED', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY',
                        'AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION')

    def setUp(self):
        super().setUp()
        from services import ai_gateway_service
        from tests.ai_gateway_fake import KEY
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_ENABLED', '0')
        self.settings.set('INTEL_FEED_URL', 'https://feed.example.test')
        self.settings.set('INTEL_FEED_LICENCE_KEY', KEY, is_secret=True)
        self.settings.set('AI_GATEWAY_ENABLED', '1')
        self.settings.set('AI_GATEWAY_ACKNOWLEDGED_AT', now().isoformat())
        self.settings.set('AI_GATEWAY_NOTICE_VERSION', str(ai_gateway_service.NOTICE_VERSION))
        self.db.session.commit()
        ai_gateway_service.reset_state()
        self.addCleanup(self._clean_gateway_settings)
        # Nothing here may reach the gateway: a request would be a review the licence's limit let through.
        asked = mock.patch('services.ai_review_service._request_gateway',
                           side_effect=AssertionError('the AI gateway was asked'))
        asked.start()
        self.addCleanup(asked.stop)
        self.gitlab = mock.patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content',
                                        return_value="print('hello')")
        self.dojo = mock.patch.object(self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path',
                                      return_value='group/proj-a')
        self.gitlab.start()
        self.dojo.start()
        self.addCleanup(self.gitlab.stop)
        self.addCleanup(self.dojo.stop)

    def hierarchy(self, name):
        from models.native import (NativeEngagement, NativeEnvironment, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        session = self.db.session
        portfolio = NativeProduct(name=f'Type for {name}')
        session.add(portfolio)
        session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        session.add(project)
        session.flush()
        engagement = NativeEngagement(name=f'Eng for {name}', product_id=project.id)
        session.add(engagement)
        session.flush()
        environment = NativeEnvironment(name='dev', project_id=engagement.id, product_id=project.id)
        tool = NativeScanTool(name=f'SARIF for {name}')
        session.add_all([environment, tool])
        session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today())
        session.add(test)
        session.commit()
        return test

    def finding_with_placeholder(self, test):
        from models.dashboard import AIReview
        from models.native import NativeFinding
        finding = NativeFinding(test_id=test.id, date=date.today(), title='SQLi', severity='High', file_path='app.py',
                                line=10, active=True, risk_level='medium')
        self.db.session.add(finding)
        self.db.session.commit()
        self.db.session.add(AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                                     user_name='AI-Review-Bot', verdict='pending', reasoning='...', reverted=False))
        self.db.session.commit()
        return finding

    def reviews(self, finding_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        return (self.db.session.query(AIReview).filter_by(finding_id=finding_id).order_by(AIReview.id).all())

    def _clean_gateway_settings(self):
        from models import SystemSetting
        from services import ai_gateway_service
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(self.GATEWAY_SETTINGS)).delete(
            synchronize_session=False)
        self.db.session.commit()
        ai_gateway_service.reset_state()


class QueuedReviewAtTheCapTestCase(_AiCase):
    """R4: a review queued before the cap was reached is resolved as `scope_disabled`, which the catch-up sweep never
    takes again, so the finding stays unreviewed after the period resets or the limit is raised."""

    def test_a_review_stopped_by_the_licence_cap_is_taken_again_by_the_sweep_once_the_limit_allows_it(self):
        from services.ai_review_service import _review_one_batch_finding, run_ai_review_catchup_sweep
        self.flag()
        self.install(limits={'ai_reviews': {'count': 1, 'period': 'month'}})
        # The one review this month's licence allows is taken (as a finished review leaves it) ...
        taken = usage.reserve_ai_review(self.db.session)
        taken.confirm()
        self.assertTrue(usage.ai_review_cap_reached(self.db.session))
        # ... and a finding queued before that waits with its placeholder row.
        finding = self.finding_with_placeholder(self.hierarchy('Prod A'))

        with mock.patch('services.ai_review_service.requests.post') as post:
            outcome = _review_one_batch_finding(self.app, finding.id, 'Prod A')
        post.assert_not_called()
        self.assertEqual(outcome, 'skipped')

        # A renewed licence with room for more reviews (the same happens when the month turns).
        self.install(licence_id='LIC-2026-0009', issued_at=now() + timedelta(seconds=1),
                     limits={'ai_reviews': {'count': 100, 'period': 'month'}})
        self.assertFalse(usage.ai_review_cap_reached(self.db.session))
        import services.ai_review_service as module
        module._sweep_in_progress = False
        # (fix-prod05: the sweep no longer starts a thread, it queues a durable job for the worker, so "taken again" is
        # an open AIReviewJob for the finding and its review row back at "pending".)
        run_ai_review_catchup_sweep(self.app)
        from models.dashboard import AIReviewJob
        self.db.session.expire_all()
        jobs = (self.db.session.query(AIReviewJob).filter(AIReviewJob.finding_id == finding.id,
                                                          AIReviewJob.status == AIReviewJob.STATUS_QUEUED).all())
        self.assertTrue(jobs,
                        'the sweep did not take the finding again (its review was resolved as '
                        f'{self.reviews(finding.id)[-1].verdict!r}); docs/intel-licence-format.md section 10 says it does')

    def test_the_text_left_on_the_finding_does_not_say_the_project_disabled_ai_review(self):
        from services.ai_review_service import _review_one_batch_finding
        self.flag()
        self.install(limits={'ai_reviews': {'count': 1, 'period': 'month'}})
        usage.reserve_ai_review(self.db.session).confirm()
        finding = self.finding_with_placeholder(self.hierarchy('Prod B'))
        with mock.patch('services.ai_review_service.requests.post'):
            _review_one_batch_finding(self.app, finding.id, 'Prod B')
        reasoning = self.reviews(finding.id)[-1].reasoning or ''
        self.assertNotIn("disabled for this finding's project", reasoning)


class StaleCapLookTestCase(_AiCase):
    """R4b: between the cheap look at the cap (cached for a minute) and the take, other workers can use the last
    review. The loser is refused by `reserve_ai_review` and the review function returns no result, which the callers
    record as a failed call. docs/intel-licence-format.md section 10 says a finding is not marked failed."""

    def test_a_review_refused_by_the_counter_is_not_marked_failed(self):
        from services.ai_review_service import _review_one_batch_finding
        self.flag()
        self.install(limits={'ai_reviews': {'count': 1, 'period': 'month'}})
        usage.reserve_ai_review(self.db.session).confirm()                 # the one review is used up ...
        limit = usage.ai_review_limit(self.db.session)
        usage._remember_cap(limit, False)                                  # ... and the cached look has not seen it
        self.assertFalse(usage.ai_review_cap_reached(self.db.session))
        finding = self.finding_with_placeholder(self.hierarchy('Prod C'))

        with mock.patch('services.ai_review_service.requests.post') as post:
            _review_one_batch_finding(self.app, finding.id, 'Prod C')

        post.assert_not_called()
        verdict = self.reviews(finding.id)[-1].verdict
        self.assertNotEqual(verdict, 'failed', 'a review the licence refused is recorded as "The AI model call failed"')


class ExistingProjectsTestCase(_LimitsCase):
    """R5: the ledger starts empty when the first licence is installed, so the Projects an installation already has
    do not count against `limits.projects`. (If the owner decides that existing Projects are free, drop this test and
    say so on the licence page, which shows "0 / 3" next to a list of more than three.)"""

    def test_projects_that_exist_before_the_licence_count_against_its_limit(self):
        for name in ('pre-1', 'pre-2', 'pre-3'):
            self.new_project(name)
        self.db.session.commit()
        self.install(kind='trial', limits={'projects': 3})
        quota = usage.project_quota(self.db.session)
        self.assertGreaterEqual(quota.used, 3, 'three Projects exist and the licence page would read "0 / 3"')
        fourth = self.new_project('fourth')
        with self.assertRaises(usage.LicenceProjectLimit):
            usage.claim_project_slot(self.db.session, fourth)
        self.db.session.rollback()


if __name__ == '__main__':
    unittest.main()
