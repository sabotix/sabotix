"""ADV-24: the automatic FP gate refuses when the finding is its CVE's only record in the test (ADV-09).

ADV-09's named-package status says where the CVE a mismatch carries lives in the same test. In
`FP_BLOCKING_STATES` (`affected_untracked`, `unknown`) the advisory's own package is in the test at an affected (or
not-shown-patched) version and no other finding carries the CVE there: closing this finding would leave the risk on
no finding. A person's "Agree" already refuses then (`risk_would_be_untracked`); now the automatic AI FP gate does
too, through the same helpers, right after ADV-22's check. Both the live path and RETRO-01 report the reason.
"""
import json
import logging
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from sqlalchemy import text

from tests import pg_support

CVE = 'CVE-2026-24024'
REASON = 'risk_would_be_untracked'


def _status(state):
    """A stored ADV-09 status in the shape `_named_package_status` writes."""
    return {'state': state, 'cve': CVE, 'finding_ids': [],
            'packages': [{'name': 'litellm', 'version': '1.83.14', 'affected': True if state == 'affected_untracked'
                          else None, 'fixed_in': ['1.84.0'], 'finding_ids': []}]}


class Adv24TestCase(unittest.TestCase):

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
            admin = User(id='admin_adv24', name='Admin ADV24', email='admin_adv24@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            product = NativeProduct(name='ADV24 portfolio')
            db.session.add(product)
            db.session.flush()
            project = NativeProject(name='adv24-service', prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id, status='active')
            tool = NativeScanTool(name='Dependency Check ADV24')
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
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'ai_review_job', 'ai_review', 'n_finding_advisory_verdict',
                          'n_false_positive_finding', 'n_false_positive', 'n_finding_lifecycle_event', 'n_note',
                          'n_finding', 'n_advisory_intel'):
                conn.execute(text(f'DELETE FROM {table}'))
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key, value in (('AI_FP_AUTO_APPLY_ENABLED', '1'), ('AI_FP_CONFIDENCE_THRESHOLD', '0.95'),
                           ('AI_FP_MIN_ASSESSED_SAMPLES', '0'), ('AI_FP_MIN_PRECISION', '0')):
            self.settings.set(key, value)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _finding(self, name='litellm-proxy-extras', version='0.4.26', cve=CVE, severity='High'):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=self.test_id, title=f'{name}:{version} - {cve}', severity=severity,
                                date=date.today() - timedelta(days=1), active=True, verified=True, false_p=False,
                                duplicate=False, out_of_scope=False, risk_accepted=False, risk_level='medium',
                                component_name=name, component_version=version, cve=cve,
                                file_path='requirements.txt')
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def _verdict(self, finding, named_status, verdict='mismatch', content_result='absent'):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, verdict=verdict, cve=CVE,
                                                         ecosystem='pypi', package_name=finding.component_name,
                                                         content_result=content_result,
                                                         named_package_status=named_status))
        self.db.session.flush()

    def _review(self, finding, job=False):
        from models.dashboard import AIReview
        from services import ai_review_jobs as jobs
        review = AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          user_name='AI-Review-Bot', verdict='flagged', assessment='false_positive',
                          confidence=0.99, evidence_quality='authoritative',
                          reason_code='advisory_package_mismatch', missing_evidence_json='[]',
                          parse_mode='strict_json', machine_verified=True, prompt_version='structured-v2',
                          model_used='model-a', reasoning='The advisory names a different package.',
                          evidence_json=json.dumps({'advisory': None}),
                          created_at=datetime.now(timezone.utc) - timedelta(hours=1))
        self.db.session.add(review)
        self.db.session.flush()
        if job:
            jobs.enqueue(self.db.session, finding_id=finding.id, flow='AUTO_TRIAGE', review_id=review.id,
                         evidence_fingerprint=jobs.evidence_fingerprint(finding), commit=False)
        self.db.session.commit()
        return review

    def _gate_for(self, finding):
        from services.ai_review_service import get_auto_fp_gate_status
        return get_auto_fp_gate_status(self._review(finding), finding, self.settings)

    def _gate(self, named_status, **verdict_kw):
        finding = self._finding()
        self._verdict(finding, named_status, **verdict_kw)
        return self._gate_for(finding)


class GateRefusesTheOnlyRecordTest(Adv24TestCase):

    def test_both_blocking_states_are_refused(self):
        from services.advisory_verdict_service import FP_BLOCKING_STATES
        self.assertEqual(FP_BLOCKING_STATES, {'affected_untracked', 'unknown'})
        for state in sorted(FP_BLOCKING_STATES):
            with self.subTest(state):
                gate = self._gate(_status(state))
                self.assertFalse(gate['eligible'])
                self.assertEqual(gate['reason_code'], REASON)
                self.assertIn(state, gate['reason'])
                self.assertIn("only record", gate['reason'])

    def test_every_other_state_passes(self):
        for state in ('relocated', 'decided_elsewhere', 'patched', 'absent'):
            with self.subTest(state):
                gate = self._gate(_status(state))
                self.assertTrue(gate['eligible'], gate)

    def test_no_status_passes(self):
        """No stored status and none live either (no local advisory for the CVE): nothing says the risk is here."""
        gate = self._gate(None)
        self.assertTrue(gate['eligible'], gate)

    def test_a_row_the_sweep_has_not_reached_is_read_live_as_the_human_path_reads_it(self):
        """Stored status NULL on a mismatch: `named_package_status` evaluates it live; the gate does the same."""
        from models.native import NativeAdvisoryIntel
        from services.advisory_verdict_service import fp_agreement_blocker, named_package_status
        proxy = self._finding()
        self._finding('litellm', '1.83.14', cve='CVE-2026-99999')   # the advisory's package, another CVE only
        self.db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-adv2-4adv-24aa', cve=CVE, ecosystem='pypi',
                                                package_name='litellm', first_patched_version='1.84.0',
                                                source='osv'))
        self._verdict(proxy, None)
        self.db.session.commit()
        self.assertTrue(fp_agreement_blocker(named_package_status(self.db.session, proxy)))
        gate = self._gate_for(proxy)
        self.assertFalse(gate['eligible'])
        self.assertEqual(gate['reason_code'], REASON)

    def test_a_changed_verdict_is_still_reported_first(self):
        """ADV-22 comes first: a row that is no longer a mismatch says so, whatever its old status."""
        gate = self._gate(_status('affected_untracked'), verdict='match')
        self.assertEqual(gate['reason_code'], 'advisory_verdict_changed')

    def test_it_is_counted_before_the_later_reasons(self):
        """Right after ADV-22: a Critical finding whose artifact carries the code is counted under the new reason."""
        finding = self._finding(severity='Critical')
        self._verdict(finding, _status('unknown'), content_result='carries_code')
        gate = self._gate_for(finding)
        self.assertEqual(gate['reason_code'], REASON)

    def test_one_query_reads_verdict_content_and_status(self):
        from services.ai_review_service import current_advisory_verdict
        finding = self._finding()
        self._verdict(finding, _status('unknown'))
        verdict, content, status = current_advisory_verdict(self.db.session, finding.id)
        self.assertEqual((verdict, content, status['state']), ('mismatch', 'absent', 'unknown'))
        self.assertEqual(current_advisory_verdict(self.db.session, finding.id + 1000), (None, None, None))


class BothPathsReportTheReasonTest(Adv24TestCase):

    def test_the_live_path_does_not_apply_and_logs_the_reason(self):
        from models.native import NativeFinding
        from services import ai_review_jobs as jobs
        from services.ai_review_service import _maybe_auto_apply_false_positive
        finding = self._finding()
        self._verdict(finding, _status('affected_untracked'))
        review = self._review(finding)
        job, _ = jobs.enqueue(self.db.session, finding_id=finding.id, flow='AUTO_TRIAGE', review_id=review.id,
                              evidence_fingerprint=jobs.evidence_fingerprint(finding))
        owner = jobs.claim_job(self.db.session, job.id)
        with patch('utils.async_sync.trigger_finding_sync') as sync, \
                self.assertLogs('services.ai_review_service', level=logging.INFO) as logs:
            applied = _maybe_auto_apply_false_positive(self.app, self.app.config['DOJO_SERVICE'], finding, review,
                                                       job_id=job.id, job_owner=owner)
        self.assertFalse(applied)
        sync.assert_not_called()
        self.assertTrue(any('shadow decision' in line and 'only record' in line for line in logs.output),
                        logs.output)
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, finding.id).false_p)

    def test_the_retro_preview_counts_the_reason(self):
        from models import User
        from services import retro_service
        eligible = self._finding()
        self._verdict(eligible, _status('relocated'))
        self._review(eligible, job=True)
        for state in ('affected_untracked', 'unknown'):
            blocked = self._finding()
            self._verdict(blocked, _status(state))
            self._review(blocked, job=True)
        run = retro_service.preview('ai_false_positive', self.db.session.get(User, 'admin_adv24'))
        self.assertEqual(run.eligible_count, 1)
        self.assertEqual(json.loads(run.reasons_json or '{}'), {REASON: 2})

    def test_the_retro_run_labels_the_reason_in_turkish(self):
        from flask_babel import force_locale
        from services.retro_ai_fp import REASON_LABELS
        self.assertIn(REASON, REASON_LABELS)
        with self.app.test_request_context(), force_locale('tr'):
            self.assertEqual(str(REASON_LABELS[REASON]), "Bulgu, CVE'nin testindeki tek kaydı")


if __name__ == '__main__':
    unittest.main()
