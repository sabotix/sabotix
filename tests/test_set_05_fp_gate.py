"""SET-05 (5): the settings page says why automatic FP application is or is not acting.

Before, `get_auto_fp_gate_status` ran per review and its reason went only to the
log. An admin who switched AI_FP_AUTO_APPLY_ENABLED on and saw nothing happen
could not find out why. The page now shows the gate's global half -- on/off,
thresholds, and each assessed cohort's samples and precision -- computed by the
same function the gate uses.
"""
import ast
import inspect
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

COHORT = dict(prompt_version='p-set05', reason_code='advisory_package_mismatch',
              model_used='m-set05', evidence_quality='authoritative')


class FakeSettings:
    def __init__(self, **values):
        self.values = values

    def get(self, key, default=None):
        value = self.values.get(key)
        return default if value is None else value


class FpGateOverviewTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            from models import db, User
            from models.dashboard import AIReview
            db.create_all()
            admin = User(id='admin_set05f', name='Admin SET05F', email='admin_set05f@test.com')
            admin.role = 'admin'
            dev = User(id='dev_set05f', name='Dev SET05F', email='dev_set05f@test.com')
            dev.role = 'developer'
            db.session.add_all([admin, dev])
            for i, (assessor, verdict) in enumerate([('admin_set05f@test.com', 'correct')] * 3
                                                    + [('dev_set05f@test.com', 'correct')]):
                db.session.add(AIReview(finding_id=1000 + i, status_type='AUTO_TRIAGE', user_email='ai@test',
                                        verdict='flagged', assessment='false_positive',
                                        human_assessment=verdict, assessed_by_email=assessor, **COHORT))
            db.session.add(AIReview(finding_id=2000, status_type='AUTO_TRIAGE', user_email='ai@test',
                                    verdict='flagged', assessment='false_positive', human_assessment='correct',
                                    assessed_by_email='admin_set05f@test.com',
                                    prompt_version='p-set05', reason_code='advisory_package_mismatch',
                                    model_used=None, evidence_quality='authoritative'))
            db.session.commit()
            db.session.remove()

    def _overview(self, **values):
        from services.ai_review_service import get_auto_fp_gate_overview
        with self.app.app_context():
            return get_auto_fp_gate_overview(FakeSettings(**values))

    def _row(self, overview, **cohort):
        return next(r for r in overview['cohorts'] if r['cohort'] == dict(COHORT, **cohort))

    def test_disabled(self):
        self.assertFalse(self._overview(AI_FP_AUTO_APPLY_ENABLED='0')['enabled'])

    def test_sample_gate(self):
        row = self._row(self._overview(AI_FP_AUTO_APPLY_ENABLED='1'))
        self.assertEqual((row['verdict'], row['sample_count'], row['correct']), ('samples', 3, 3))  # developer's not counted

    def test_precision_gate(self):
        row = self._row(self._overview(AI_FP_AUTO_APPLY_ENABLED='1', AI_FP_MIN_ASSESSED_SAMPLES='3'))
        self.assertEqual(row['verdict'], 'precision')          # Wilson lower bound of 3/3 is far below 0.99
        self.assertLess(row['precision_lower_bound'], 0.99)

    def test_authorised(self):
        row = self._row(self._overview(AI_FP_AUTO_APPLY_ENABLED='1', AI_FP_MIN_ASSESSED_SAMPLES='3',
                                       AI_FP_MIN_PRECISION='0.3'))
        self.assertEqual(row['verdict'], 'authorised')

    def test_incomplete_cohort_only_while_calibration_is_in_force(self):
        overview = self._overview(AI_FP_AUTO_APPLY_ENABLED='1')
        self.assertEqual(self._row(overview, model_used=None)['verdict'], 'incomplete')
        overview = self._overview(AI_FP_AUTO_APPLY_ENABLED='1', AI_FP_MIN_ASSESSED_SAMPLES='0',
                                  AI_FP_MIN_PRECISION='0')
        self.assertNotEqual(self._row(overview, model_used=None)['verdict'], 'incomplete')

    def test_the_gate_uses_the_same_calculation(self):
        from services import ai_review_service
        tree = ast.parse(inspect.getsource(ai_review_service.get_auto_fp_gate_status))
        called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertIn('_auto_fp_cohort_verdict', called)
        self.assertIn('_auto_fp_thresholds', called)
        source = inspect.getsource(ai_review_service.get_auto_fp_gate_status)
        self.assertNotIn('human_assessment', source)   # no second cohort query of its own

    def test_package_confirmation_is_the_last_refusal(self):
        """CPE-02 part 11: the package-level refusal comes after every other one, so no refusal the cohort counts
        changes its reason; and the gate still admits only a machine-verified `advisory_package_mismatch` (part 9:
        `cpe_match_refuted` never passes)."""
        from services import ai_review_service
        source = inspect.getsource(ai_review_service.get_auto_fp_gate_status)
        self.assertLess(source.index('_auto_fp_cohort_verdict('), source.index('package_confirmation('))
        self.assertLess(source.index('package_confirmation('), source.index("'eligible': True"))
        codes = [node.value for node in ast.walk(ast.parse(source))
                 if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertIn('advisory_package_mismatch', codes)
        self.assertNotIn('cpe_match_refuted', codes)
        self.assertIn('if not review.machine_verified:', source)


class FpGatePanelTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        FpGateOverviewTest.setUpClass.__func__(cls)
        cls.app.config['WTF_CSRF_ENABLED'] = False

    def _page(self, enabled):
        from models import SystemSetting, db
        with self.app.app_context():
            row = db.session.get(SystemSetting, 'AI_FP_AUTO_APPLY_ENABLED') or SystemSetting(key='AI_FP_AUTO_APPLY_ENABLED')
            row.value = enabled
            db.session.add(row)
            db.session.commit()
            db.session.remove()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'admin_set05f'
            sess['_fresh'] = True
        res = client.get('/config/settings/ai-review')
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)

    def test_panel_says_disabled(self):
        html = self._page('0')
        self.assertIn('id="fp-gate-status"', html)
        self.assertIn('Automatic FP application is <strong>disabled</strong>', html)

    def test_panel_shows_the_shadow_mode_count(self):
        html = self._page('1')
        self.assertIn('Shadow mode: 3/50', html)
        self.assertIn('p-set05 / advisory_package_mismatch / m-set05 / authoritative', html)


if __name__ == '__main__':
    unittest.main()
