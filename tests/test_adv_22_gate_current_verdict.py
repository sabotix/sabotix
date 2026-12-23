"""ADV-22: the automatic FP gate reads the finding's advisory verdict as it stands today, not only the review's stamp.

`AIReview.machine_verified` records what the advisory data said when the review ran. ADV-21 had to repair 150 such
stamps by data after the v0.5.5 rule changes. Now an `advisory_package_mismatch` review passes the gate only while
the finding's verdict row (read by finding_id, so a GHSA-only row with a blank cve works too) still says `mismatch`
and the ADV-13 content result does not contradict it; anything else is refused as `advisory_verdict_changed`. The
stamp stays necessary. The finding card says "Machine verified" on the same terms.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class Adv22TestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            db.create_all()
            admin = User(id='admin_adv22', name='Admin ADV22', email='admin_adv22@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            product = NativeProduct(name='ADV22 portfolio')
            db.session.add(product)
            db.session.flush()
            project = NativeProject(name='adv22-service', prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='prod', product_id=project.id, status='active')
            tool = NativeScanTool(name='Trivy Scan')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key, value in (('AI_FP_AUTO_APPLY_ENABLED', '1'), ('AI_FP_CONFIDENCE_THRESHOLD', '0.95'),
                           ('AI_FP_MIN_ASSESSED_SAMPLES', '0'), ('AI_FP_MIN_PRECISION', '0')):
            self.settings.set(key, value)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _finding(self, cve='CVE-2026-22022'):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=self.test_id, title=f'{cve or "GHSA-only"} in lib', severity='High',
                                date=date.today() - timedelta(days=1), active=True, verified=True, false_p=False,
                                duplicate=False, out_of_scope=False, risk_accepted=False, risk_level='medium',
                                component_name='lib', component_version='1.0', cve=cve)
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def _verdict(self, finding, verdict, content_result=None, cve='CVE-2026-22022'):
        from models.native import NativeFindingAdvisoryVerdict
        if verdict is not None:
            self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, verdict=verdict, cve=cve,
                                                             content_result=content_result))
            self.db.session.flush()

    def _review(self, finding, machine_verified=True):
        from models.dashboard import AIReview
        review = AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          user_name='AI-Review-Bot', verdict='flagged', assessment='false_positive',
                          confidence=0.99, evidence_quality='authoritative',
                          reason_code='advisory_package_mismatch', missing_evidence_json='[]',
                          parse_mode='strict_json', machine_verified=machine_verified, prompt_version='structured-v2',
                          model_used='model-a', reasoning='The advisory names a different package.',
                          evidence_json=json.dumps({'advisory': None}),
                          created_at=datetime.now(timezone.utc))
        self.db.session.add(review)
        self.db.session.commit()
        return review

    def _gate(self, verdict, content_result=None, machine_verified=True, cve='CVE-2026-22022'):
        from services.ai_review_service import get_auto_fp_gate_status
        finding = self._finding(cve=cve)
        self._verdict(finding, verdict, content_result, cve=cve or '')
        review = self._review(finding, machine_verified=machine_verified)
        return get_auto_fp_gate_status(review, finding, self.settings)


class GateReadsTodaysVerdictTest(Adv22TestCase):

    def test_a_stamped_review_whose_verdict_is_now_match_is_refused(self):
        gate = self._gate('match')
        self.assertFalse(gate['eligible'])
        self.assertEqual(gate['reason_code'], 'advisory_verdict_changed')
        self.assertIn('match', gate['reason'])

    def test_every_verdict_but_mismatch_and_a_missing_row_are_refused(self):
        for verdict in ('undecided', 'no_local_advisory', 'insufficient_identity', None):
            with self.subTest(verdict):
                gate = self._gate(verdict)
                self.assertFalse(gate['eligible'])
                self.assertEqual(gate['reason_code'], 'advisory_verdict_changed')

    def test_mismatch_with_the_content_absent_is_accepted(self):
        gate = self._gate('mismatch', content_result='absent')
        self.assertTrue(gate['eligible'], gate)

    def test_mismatch_not_yet_content_checked_is_accepted(self):
        self.assertTrue(self._gate('mismatch')['eligible'])

    def test_mismatch_whose_artifact_carries_the_code_is_still_refused_by_adv_13(self):
        gate = self._gate('mismatch', content_result='carries_code')
        self.assertFalse(gate['eligible'])
        self.assertEqual(gate['reason_code'], 'advisory_content_carries_code')

    def test_the_stamp_stays_necessary(self):
        gate = self._gate('mismatch', content_result='absent', machine_verified=False)
        self.assertFalse(gate['eligible'])
        self.assertEqual(gate['reason_code'], 'not_machine_verified')

    def test_a_ghsa_only_finding_is_read_by_finding_id(self):
        """ADV-17 stores GHSA-only findings with a blank cve on the verdict row."""
        gate = self._gate('mismatch', content_result='absent', cve=None)
        self.assertTrue(gate['eligible'], gate)

    def test_the_live_path_does_not_apply_a_review_whose_verdict_changed(self):
        from models.native import NativeFinding
        from services import ai_review_jobs as jobs
        from services.ai_review_service import _maybe_auto_apply_false_positive
        finding = self._finding()
        self._verdict(finding, 'match')
        review = self._review(finding)
        job, _ = jobs.enqueue(self.db.session, finding_id=finding.id, flow='AUTO_TRIAGE', review_id=review.id,
                              evidence_fingerprint=jobs.evidence_fingerprint(finding))
        owner = jobs.claim_job(self.db.session, job.id)
        with patch('utils.async_sync.trigger_finding_sync') as sync:
            applied = _maybe_auto_apply_false_positive(self.app, self.app.config['DOJO_SERVICE'], finding, review,
                                                       job_id=job.id, job_owner=owner)
        self.assertFalse(applied)
        sync.assert_not_called()
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, finding.id).false_p)

    def test_the_retroactive_run_has_a_label_for_the_refusal(self):
        from services.retro_ai_fp import REASON_LABELS
        self.assertIn('advisory_verdict_changed', REASON_LABELS)


class FindingCardTest(Adv22TestCase):

    def _page(self, finding):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'admin_adv22'
            sess['_fresh'] = True
        response = client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_card_does_not_say_machine_verified_when_todays_verdict_disagrees(self):
        finding = self._finding()
        self._verdict(finding, 'match')
        self._review(finding)
        html = self._page(finding)
        # FP-DECISION-CARD-01 (69ab15a3): the recommendation is the decision card's AI check
        self.assertIn('data-fpdc-check="ai"', html)
        self.assertNotIn('· Machine verified', html)
        self.assertNotIn('Machine verified against advisory data.', html)
        self.assertIn('data-machine-verified-stale', html)
        self.assertIn('Machine verified when reviewed, but the advisory data no longer confirms the package '
                      'mismatch.', html)

    def test_the_card_says_machine_verified_while_the_verdict_still_backs_it(self):
        finding = self._finding()
        self._verdict(finding, 'mismatch', content_result='absent')
        self._review(finding)
        html = self._page(finding)
        self.assertIn('· Machine verified', html)
        self.assertIn('Machine verified against advisory data.', html)
        self.assertNotIn('data-machine-verified-stale', html)


if __name__ == '__main__':
    unittest.main()
