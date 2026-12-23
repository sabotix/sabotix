"""Security review of INT-06 part G (cloud/review-int06-g): a review that is queued when the AI gateway pauses.

FINDING 1 (medium). `_review_one_batch_finding` re-checks `should_trigger_ai_review(f_id)` right before the model
call. With the AI gateway as the only provider, that check is False as soon as the gateway is paused (its own cooldown
after a `limit_reached`, `licence_inactive` or `fair_use_exceeded` refusal) or is remembered at its licence limit
(`ai_gateway_service.limit_exhausted`). The worker then calls `_abandon_out_of_scope`, which turns the pending row into a
terminal `VERDICT_SCOPE_DISABLED` row ("AI review is disabled for this finding's project"). The catch-up sweep only
re-dispatches findings whose latest verdict is None or 'failed', so such a finding is never reviewed once the pause is
over, and its page says its project switched AI review off. The part G code and report say a paused gateway makes
a review wait (`ai_gateway_paused`, placeholder cleared, "the sweep takes it later"); that holds only for the one
finding whose request got the refusal, not for the rest of the same batch, which is the usual case: an import queues
dozens of findings and the licence limit is reached in the middle of them.

These tests pass once a paused or exhausted gateway leaves the queued finding re-reviewable (no scope-disabled row).
No real address and no real key: the gateway is `tests/ai_gateway_fake.py` on 127.0.0.1, the key a placeholder.
"""
import os
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

from tests import pg_support
from tests.ai_gateway_fake import INSTALLATION_ID, KEY, FakeGateway, error

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

OWN_KEYS = ('AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION', 'AI_GATEWAY_PRIORITY',
            'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY', 'AI_REVIEW_ENABLED', 'OPENROUTER_ENABLED', 'OPENAI_API_KEY',
            'GOOGLE_AI_STUDIO_API_KEY', 'CUSTOM_OPENAI_ENABLED', 'AI_GATEWAY_INSTALLATION_ID',
            'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY')


def _hierarchy(db, name):
    from models.native import (NativeEngagement, NativeEnvironment, NativeProduct, NativeProject, NativeScanTool,
                               NativeTest)
    product_type = NativeProduct(name=f'Type for {name}')
    db.session.add(product_type)
    db.session.flush()
    project = NativeProject(name=name, prod_type_id=product_type.id)
    db.session.add(project)
    db.session.flush()
    engagement = NativeEngagement(name=f'Engagement for {name}', product_id=project.id)
    db.session.add(engagement)
    db.session.flush()
    environment = NativeEnvironment(name='dev', project_id=engagement.id, product_id=project.id)
    db.session.add(environment)
    db.session.flush()
    tool = NativeScanTool(name=f'SARIF for {name}')
    db.session.add(tool)
    db.session.flush()
    test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today(),
                      commit_hash='0f1e2d3c4b5a')
    db.session.add(test)
    db.session.flush()
    return test


def _finding(db, test_id, title):
    from models.native import NativeFinding
    finding = NativeFinding(test_id=test_id, title=title, severity='High', date=date.today(), file_path='app.py',
                            line=10, active=True, risk_level='medium')
    db.session.add(finding)
    db.session.flush()
    return finding


class PausedGatewayBatchTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in OWN_KEYS:
            os.environ.pop(key, None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._cleanup)
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.gitlab = patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content', return_value="print('hello')")
        self.gitlab.start()
        self.addCleanup(self.gitlab.stop)
        self.dojo = patch.object(self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value='group/proj-a')
        self.dojo.start()
        self.addCleanup(self.dojo.stop)
        self.fake = FakeGateway()
        self.fake.__enter__()
        self.addCleanup(self.fake.__exit__, None, None, None)
        from services import ai_gateway_service
        ai_gateway_service.reset_state()
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_ENABLED', '0')        # the gateway is the only provider
        self.settings.set('INTEL_FEED_URL', self.fake.url)
        self.settings.set('INTEL_FEED_LICENCE_KEY', KEY, is_secret=True)
        self.settings.set('AI_GATEWAY_ENABLED', '1')
        self.settings.set('AI_GATEWAY_ACKNOWLEDGED_AT', datetime.now(timezone.utc).isoformat())
        self.settings.set('AI_GATEWAY_NOTICE_VERSION', str(ai_gateway_service.NOTICE_VERSION))
        from models import SystemSetting
        self.db.session.add(SystemSetting(key='AI_GATEWAY_INSTALLATION_ID', value=INSTALLATION_ID, is_secret=False))
        self.db.session.commit()
        import services.ai_review_service as ai_review
        ai_review._sweep_in_progress = False
        self.forget()

    def _cleanup(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(OWN_KEYS)).delete(synchronize_session=False)
        self.db.session.commit()
        from services import ai_gateway_service
        ai_gateway_service.reset_state()
        self.db.session.remove()
        self.ctx.pop()

    def forget(self):
        from flask import g
        g.pop('_settings_request_memo', None)

    # -- helpers ----------------------------------------------------------------------------------------------

    def queued_finding(self, name):
        """A finding with the 'pending' placeholder `_perform_batch_review` creates for every finding of a batch."""
        from models.dashboard import AIReview
        finding = _finding(self.db, _hierarchy(self.db, name).id, f'Finding of {name}')
        self.db.session.add(AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                                     user_name='AI-Review-Bot', verdict='pending', reasoning='...', reverted=False))
        self.db.session.commit()
        return finding.id

    def review_one(self, finding_id, name):
        from services.ai_review_service import _review_one_batch_finding
        self.forget()
        return _review_one_batch_finding(self.app, finding_id, name)

    def verdicts(self, finding_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        return [row.verdict for row in self.db.session.query(AIReview).filter_by(finding_id=finding_id).all()]

    def assertReReviewable(self, finding_id):
        """The catch-up sweep re-dispatches a finding whose latest verdict is None (no row) or 'failed'; any other
        verdict, 'scope_disabled' included, is final to it (`run_ai_review_catchup_sweep`)."""
        from services.ai_review_service import VERDICT_SCOPE_DISABLED
        verdicts = self.verdicts(finding_id)
        self.assertNotIn(VERDICT_SCOPE_DISABLED, verdicts,
                         'a queued finding was recorded as "AI review is disabled for its project" because the '
                         f'gateway was paused; rows: {verdicts}')
        self.assertTrue(all(v in ('failed',) for v in verdicts), verdicts)

    # -- the tests --------------------------------------------------------------------------------------------

    def test_a_finding_queued_behind_a_limit_refusal_is_not_recorded_as_disabled(self):
        """The first finding of a batch gets `limit_reached` and the gateway pauses; the second was queued already."""
        resets = (datetime.now(timezone.utc) + timedelta(days=9)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.fake.script(error(429, 'limit_reached', resets_at=resets,
                               headers={'X-Secops-AI-Used': '100', 'X-Secops-AI-Limit': '100',
                                        'X-Secops-AI-Period': 'month', 'X-Secops-AI-Resets-At': resets}))
        first = self.queued_finding('Prod A')
        second = self.queued_finding('Prod B')
        self.assertEqual(self.review_one(first, 'Prod A'), 'skipped')          # waits, as the report says
        # Its row stays, resolved with the pause's text, so the catch-up sweep can take it again (AI-REASK-01-F1).
        self.assertEqual(self.verdicts(first), ['failed'])
        self.assertEqual(len(self.fake.chats), 1)
        self.assertEqual(self.review_one(second, 'Prod B'), 'skipped')
        self.assertEqual(len(self.fake.chats), 1, 'a paused gateway is not asked again')
        self.assertReReviewable(second)

    def test_a_finding_queued_behind_the_last_allowed_review_is_not_recorded_as_disabled(self):
        """The gateway answered the last review the licence allows (used == limit) and said nothing negative; the
        remembered numbers alone make the gateway unusable for the findings still queued."""
        from services import ai_gateway_service
        from services.ai_gateway_client import GatewayUsage
        ai_gateway_service.remember_usage(GatewayUsage(used=100, limit=100, period='month',
                                                       resets_at=datetime.now(timezone.utc) + timedelta(days=9)))
        queued = self.queued_finding('Prod C')
        self.assertEqual(self.review_one(queued, 'Prod C'), 'skipped')
        self.assertEqual(self.fake.chats, [])
        self.assertReReviewable(queued)


if __name__ == '__main__':
    unittest.main()
