"""
Tests for services/ai_review_service.py's core single-finding review pipeline.

Regression coverage for a bug that made every interactive AI review (triggered
whenever a human marks a finding False Positive / Risk Accepted) crash before
ever reaching the LLM: _perform_review resolved the finding's product via
finding.test.engagement.product — but NativeTest has no .engagement attribute
(that's legacy terminology; the native model uses .environment). The
AttributeError was swallowed by the caller's bare except, leaving the AIReview
row stuck at verdict='pending' forever and the UI showing a permanent
"AI Review in Progress" spinner.
"""
import os
import sys
import unittest
import json
from datetime import date, datetime, timezone
from unittest.mock import patch, MagicMock, ANY

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db, product_name="Prod A"):
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name=f"Type for {product_name}")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name=f"Proj for {product_name}", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name=f"SARIF for {product_name}")
    db.session.add(tool); db.session.flush()
    # An immutable scanned commit, as a real scan records. AI review now refuses
    # to overturn a human decision on code fetched from a moving branch tip
    # (lifecycle-13), so a fixture with no commit_hash would exercise the
    # refusal path rather than the reversal these tests are about.
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                      commit_hash='0f1e2d3c4b5a')
    db.session.add(test); db.session.flush()
    return test


def _make_finding(db, test_id, title="SQLi", severity="High", file_path="app.py", line=10,
                  risk_level="medium"):
    from models.native import NativeFinding
    # risk_level defaults to a scored, non-urgent value: the shared threat-intel
    # gate refuses to auto-apply anything against an UNSCORED finding, so a
    # fixture with risk_level=None would block every auto-FP test for the wrong
    # reason. Pass risk_level=None explicitly to test that refusal.
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today(),
                       file_path=file_path, line=line, active=True, risk_level=risk_level)
    db.session.add(f); db.session.flush()
    return f


def _openrouter_response(verdict, reasoning="Looks fine.", *, flow='AUTO_TRIAGE', structured=False):
    resp = MagicMock()
    resp.status_code = 200
    content = {'verdict': verdict, 'reasoning': reasoning}
    if structured:
        assessments = {
            'AUTO_TRIAGE': {
                'confirmed': 'valid_finding',
                'flagged': 'false_positive',
            },
            'false_p': {
                'confirmed': 'uphold_false_positive',
                'flagged': 'reject_false_positive',
            },
            'risk_accepted': {
                'confirmed': 'uphold_risk_acceptance',
                'flagged': 'reject_risk_acceptance',
            },
        }
        content.update({
            'assessment': assessments[flow][verdict],
            'confidence': 0.99,
            'evidence_quality': 'corroborated',
            'reason_code': 'valid_affected_component',
            'evidence': [{'claim': 'The finding remains exploitable.', 'source': 'review context'}],
            'missing_evidence': [],
        })
    resp.json.return_value = {
        'choices': [{'message': {'content': json.dumps(content)}, 'finish_reason': 'stop'}]
    }
    return resp


def _openrouter_failure_response():
    resp = MagicMock()
    resp.status_code = 500
    resp.text = "Internal Server Error"
    resp.content = b'{"error": {"message": "boom"}}'
    resp.json.return_value = {'error': {'message': 'boom'}}
    return resp

from tests import pg_support
from sqlalchemy import text


class AiReviewServiceTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

        settings = self.app.config.get('SETTINGS_SERVICE')
        settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        # The review workers now re-check enablement at the outbound boundary
        # (lifecycle-06), not just at dispatch, so a worker driven directly by
        # a test needs the switch on for the same reason a real one does. Tests
        # that are about the switch itself set it back to '0' explicitly.
        settings.set('AI_REVIEW_ENABLED', '1')

        # Avoid a real GitLab call — the review must still work even when the
        # code snippet can't be fetched (existing "(Source code could not be
        # retrieved)" fallback), so returning None here exercises that path too.
        self.gitlab_patch = patch.object(
            self.app.config['GITLAB_SERVICE'], 'get_file_content', return_value="print('hello')"
        )
        self.gitlab_patch.start()
        self.dojo_patch = patch.object(
            self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value='group/proj-a'
        )
        self.dojo_patch.start()

        self.db.session.commit()

        # run_ai_review_catchup_sweep()'s reentrancy guard is a bare module
        # global (safe in production because only one gunicorn worker ever
        # runs the scheduled job) -- but that means it persists across tests
        # in this process unless reset, so a test that mocks
        # threading.Thread away entirely (never actually running run_sweep's
        # `finally: _release_sweep_lock()`) would otherwise leak
        # _sweep_in_progress=True into every later test.
        import services.ai_review_service as _ai_review_module
        _ai_review_module._sweep_in_progress = False

    def tearDown(self):
        self.gitlab_patch.stop()
        self.dojo_patch.stop()
        self.db.session.remove()
        self.ctx.pop()

    # -----------------------------------------------------------------------
    # Regression: product resolution must not crash (the core bug)
    # -----------------------------------------------------------------------

    def test_perform_review_resolves_product_without_crashing(self):
        """Direct regression test for the finding.test.engagement AttributeError."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post', return_value=_openrouter_response('confirmed')):
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'sanitized elsewhere', False)

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, 'confirmed')
        self.assertNotEqual(review.verdict, 'pending')

    def test_build_prompt_uses_scan_tool_not_test_type(self):
        """Regression for the finding.test.test_type AttributeError (masked by the
        product-resolution crash until that was fixed)."""
        from services.ai_review_service import _build_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        prompt = _build_prompt(f, "print('hello')", 'false_p', 'Test User', 'note')
        self.assertIn('SARIF', prompt)

    def test_build_prompt_includes_todays_date(self):
        """Regression: the model has no way to know the actual current date
        from its own training data, and without it grounds recency
        judgments in its (stale) training cutoff -- confirmed live, it
        flagged a genuine current-year CVE as a "future/synthetic"
        placeholder finding and reasoned the same way on the identical
        pattern across multiple other findings. Prompt now states today's
        date explicitly as ground truth."""
        from datetime import datetime, timezone
        from services.ai_review_service import _build_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        prompt = _build_prompt(f, "print('hello')", 'false_p', 'Test User', 'note')
        self.assertIn(datetime.now(timezone.utc).date().isoformat(), prompt)

    def test_build_batch_prompt_includes_todays_date(self):
        from datetime import datetime, timezone
        from services.ai_review_service import _build_batch_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        prompt = _build_batch_prompt(f, "print('hello')")
        self.assertIn(datetime.now(timezone.utc).date().isoformat(), prompt)

    def test_build_prompt_warns_against_component_misattribution_false_positives(self):
        """Regression: confirmed live -- auto-triage repeatedly dismissed
        findings as false positive purely because a scanner attributed a
        vulnerable dependency version to the wrong build artifact (a
        compiled client-side JS bundle instead of the actual server
        runtime), without checking whether the same vulnerable version was
        genuinely in use elsewhere in the deployment."""
        from services.ai_review_service import _build_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        prompt = _build_prompt(f, "print('hello')", 'false_p', 'Test User', 'note')
        self.assertIn('attribution', prompt.lower())

    def test_build_batch_prompt_warns_against_component_misattribution_false_positives(self):
        from services.ai_review_service import _build_batch_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        prompt = _build_batch_prompt(f, "print('hello')")
        self.assertIn('attribution', prompt.lower())

    def test_batch_sast_prompt_requires_source_sink_and_sanitizer_evidence(self):
        from services.ai_review_service import _build_batch_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.cwe = 89
        self.db.session.commit()

        prompt = _build_batch_prompt(f, "query = f'SELECT * FROM t WHERE id={value}'")
        self.assertIn('security impact only', prompt)
        self.assertIn('source, sink', prompt)
        self.assertIn('effective_sanitizer', prompt)
        self.assertIn('insufficient_code_context', prompt)

    def test_dependency_prompt_keeps_sca_specific_decision_vocabulary(self):
        from services.ai_review_service import _build_dependency_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.component_name = 'requests'
        f.component_version = '2.0.0'
        f.line = None
        self.db.session.commit()

        prompt = _build_dependency_prompt(f)
        self.assertIn('advisory_package_mismatch', prompt)
        self.assertIn('valid_affected_component', prompt)
        self.assertNotIn('tainted_flow_confirmed', prompt)

    def test_structured_response_captures_confidence_and_evidence(self):
        from services.ai_review_service import _parse_verdict_response

        response = _parse_verdict_response(json.dumps({
            'verdict': 'flagged',
            'assessment': 'false_positive',
            'confidence': 0.97,
            'evidence_quality': 'authoritative',
            'reason_code': 'advisory_package_mismatch',
            'evidence': [{'claim': 'Package mismatch', 'source': 'GHSA-test'}],
            'missing_evidence': [],
            'reasoning': 'The reviewed advisory names another package.',
        }))

        verdict, reasoning, _ = response
        self.assertEqual(verdict, 'flagged')
        self.assertIn('another package', reasoning)
        self.assertEqual(response.metadata['assessment'], 'false_positive')
        self.assertEqual(response.metadata['confidence'], 0.97)
        self.assertEqual(response.metadata['parse_mode'], 'strict_json')

    def test_truncated_response_is_manual_review_not_recovered_verdict(self):
        from services.ai_review_service import _parse_verdict_response

        response = _parse_verdict_response(
            '{"verdict": "flagged", "assessment": "reject_false_positive"',
            finish_reason='length',
            provider='custom-openai',
        )

        self.assertEqual(response.verdict, 'needs_review')
        self.assertEqual(response.metadata['parse_mode'], 'truncated_json')
        self.assertEqual(response.metadata['recovered_verdict'], 'flagged')
        self.assertIn('left unchanged', response.reasoning)
        self.assertNotIn('Reasoning was truncated by the LLM token constraints', response.reasoning)

    def test_dependency_prompt_distinguishes_record_from_sibling_exposure(self):
        from services.ai_review_service import _build_dependency_prompt

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, title='CVE-2026-42579')
        f.component_name = 'io.netty:netty-transport'
        f.component_version = '4.1.132.Final'
        f.cve = 'CVE-2026-42579'
        self.db.session.commit()
        evidence = {
            'machine_verified_package_mismatch': True,
            'finding_package': 'io.netty:netty-transport',
            'affected_packages': [{'name': 'io.netty:netty-codec-dns'}],
        }

        prompt = _build_dependency_prompt(f, advisory_evidence=evidence)

        self.assertIn('exact CVE + ecosystem + package + version', prompt)
        self.assertIn('machine_verified_package_mismatch', prompt)
        self.assertIn('advisory_package_mismatch', prompt)
        self.assertIn('insufficient_evidence', prompt)

    def _local_netty_advisory(self):
        """The advisory table's row for GHSA-cm33-6792-r9fm: the local table is the only evidence source (INT-09 part 8)."""
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(
            advisory_id='GHSA-cm33-6792-r9fm', cve='CVE-2026-42579', ecosystem='maven',
            package_name='io.netty:netty-codec-dns', vulnerable_version_range='<= 4.1.132.Final',
            first_patched_version='4.1.133.Final', advisory_url='https://github.com/advisories/GHSA-cm33-6792-r9fm',
            source='github_advisory'))
        self.db.session.commit()

    def test_reviewed_advisory_package_mismatch_is_machine_verified(self):
        from services.advisory_evidence_service import collect_advisory_evidence

        self._local_netty_advisory()
        with patch('requests.sessions.Session.request',
                   side_effect=AssertionError('advisory evidence sent a request')):
            evidence = collect_advisory_evidence('CVE-2026-42579', 'maven', 'org.apache.commons:commons-lang3')

        self.assertEqual(evidence['source'], 'local_advisory_database')
        self.assertFalse(evidence['package_match'])
        self.assertFalse(evidence['same_group_different_artifact'])
        self.assertTrue(evidence['machine_verified_package_mismatch'])
        self.assertEqual(
            evidence['affected_packages'][0]['name'],
            'io.netty:netty-codec-dns',
        )

    def test_reviewed_advisory_same_group_different_artifact_softens_mismatch(self):
        from services.advisory_evidence_service import collect_advisory_evidence

        self._local_netty_advisory()
        with patch('requests.sessions.Session.request',
                   side_effect=AssertionError('advisory evidence sent a request')):
            evidence = collect_advisory_evidence('CVE-2026-42579', 'maven', 'io.netty:netty-transport')

        self.assertFalse(evidence['package_match'])
        self.assertTrue(evidence['same_group_different_artifact'])
        self.assertFalse(evidence['machine_verified_package_mismatch'])
        self.assertEqual(
            evidence['affected_packages'][0]['name'],
            'io.netty:netty-codec-dns',
        )

    def test_unverified_authoritative_mismatch_claim_is_downgraded(self):
        """Finding #160315: the model reasoned a cross-ecosystem .NET/NuGet
        advisory onto an unrelated Java/Maven artifact and self-labeled it
        evidence_quality='authoritative' even though the advisory evidence we
        supplied said machine_verified_package_mismatch=False (no_local_advisory
        for the maven ecosystem). _apply_structured_result must not persist
        'authoritative' for a claim our own advisory data does not back."""
        from models.dashboard import AIReview
        from services.ai_review_service import LLMReviewResult, _apply_structured_result

        review = AIReview(finding_id=1, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          verdict='flagged')
        result = LLMReviewResult(verdict='flagged', reasoning='Cross-ecosystem, not affected.',
                                 metadata={'assessment': 'false_positive', 'confidence': 1.0,
                                          'evidence_quality': 'authoritative',
                                          'reason_code': 'advisory_package_mismatch',
                                          'parse_mode': 'strict_json'})
        advisory_evidence = {
            'lookup_status': 'found', 'source': 'local_advisory_database',
            'ecosystem': 'maven', 'package_match': False,
            'machine_verified_package_mismatch': False,
            'affected_packages': [{'ecosystem': 'nuget', 'name': 'OpenTelemetry.Exporter.Jaeger'}],
        }

        _apply_structured_result(review, result, 'AUTO_TRIAGE', advisory_evidence=advisory_evidence)

        self.assertEqual(review.evidence_quality, 'inferred')
        self.assertEqual(review.reason_code, 'advisory_package_mismatch', 'the claim kind is still true')
        self.assertFalse(review.machine_verified)

    def test_a_backed_authoritative_mismatch_claim_is_left_alone(self):
        from models.dashboard import AIReview
        from services.ai_review_service import LLMReviewResult, _apply_structured_result

        review = AIReview(finding_id=1, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          verdict='flagged')
        result = LLMReviewResult(verdict='flagged', reasoning='Advisory names a different package.',
                                 metadata={'assessment': 'false_positive', 'confidence': 0.99,
                                          'evidence_quality': 'authoritative',
                                          'reason_code': 'advisory_package_mismatch',
                                          'parse_mode': 'strict_json'})
        advisory_evidence = {'machine_verified_package_mismatch': True}

        _apply_structured_result(review, result, 'AUTO_TRIAGE', advisory_evidence=advisory_evidence)

        self.assertEqual(review.evidence_quality, 'authoritative')
        self.assertTrue(review.machine_verified)

    def test_authoritative_claims_for_other_reason_codes_are_not_touched(self):
        """The guard is scoped to advisory_package_mismatch -- a SAST finding's
        own 'authoritative' (e.g. source from the immutable scanned commit)
        means something else entirely and must not be downgraded."""
        from models.dashboard import AIReview
        from services.ai_review_service import LLMReviewResult, _apply_structured_result

        review = AIReview(finding_id=1, status_type='false_p', user_email='system@ai-review',
                          verdict='confirmed')
        result = LLMReviewResult(verdict='confirmed', reasoning='Source confirms the sink is reachable.',
                                 metadata={'assessment': 'valid_finding', 'confidence': 0.9,
                                          'evidence_quality': 'authoritative',
                                          'reason_code': 'sink_reachable',
                                          'parse_mode': 'strict_json'})

        _apply_structured_result(review, result, 'false_p', advisory_evidence=None)

        self.assertEqual(review.evidence_quality, 'authoritative')

    def test_cpe_match_refuted_is_capped_beside_amb_03(self):
        """CPE-02 part 9: the CPE check is an observation, not a reviewed advisory. `cpe_match_refuted` is never
        stored `authoritative`, in any flow; without a stored refuting result it is at most `inferred`; and it never
        earns the machine-verified stamp."""
        from models.dashboard import AIReview
        from services.ai_review_service import LLMReviewResult, _apply_structured_result

        def apply(status_type, assessment, cpe):
            review = AIReview(finding_id=1, status_type=status_type, user_email='system@ai-review',
                              verdict='flagged')
            result = LLMReviewResult(verdict='flagged', reasoning='The fix releases did not change this jar.',
                                     metadata={'assessment': assessment, 'confidence': 0.99,
                                               'evidence_quality': 'authoritative',
                                               'reason_code': 'cpe_match_refuted', 'parse_mode': 'strict_json'})
            evidence = {'machine_verified_package_mismatch': False}
            if cpe:
                evidence['cpe'] = {'result': cpe, 'basis': ['fix_invariant']}
            _apply_structured_result(review, result, status_type, advisory_evidence=evidence)
            return review

        for status_type, assessment in (('AUTO_TRIAGE', 'false_positive'), ('false_p', 'uphold_false_positive')):
            refuted = apply(status_type, assessment, 'refuted')
            self.assertEqual((refuted.evidence_quality, refuted.machine_verified), ('corroborated', False))
            self.assertEqual(apply(status_type, assessment, 'suspect').evidence_quality, 'inferred')
            self.assertEqual(apply(status_type, assessment, None).evidence_quality, 'inferred')

    def test_auto_fp_gate_requires_all_machine_and_confidence_guards(self):
        from models.dashboard import AIReview
        from services.ai_review_service import get_auto_fp_gate_status

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, severity='High')
        review = AIReview(
            finding_id=f.id,
            status_type='AUTO_TRIAGE',
            user_email='system@ai-review',
            verdict='flagged',
            assessment='false_positive',
            confidence=0.98,
            evidence_quality='authoritative',
            reason_code='advisory_package_mismatch',
            missing_evidence_json='[]',
            parse_mode='strict_json',
            machine_verified=True,
        )
        self.db.session.add(review)
        # ADV-22: the gate also needs today's verdict row to say mismatch.
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=f.id, verdict='mismatch'))
        self.db.session.commit()
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_FP_AUTO_APPLY_ENABLED', '1')
        settings.set('AI_FP_CONFIDENCE_THRESHOLD', '0.95')
        settings.set('AI_FP_MIN_ASSESSED_SAMPLES', '0')
        settings.set('AI_FP_MIN_PRECISION', '0')

        self.assertTrue(get_auto_fp_gate_status(review, f, settings)['eligible'])
        f.severity = 'Critical'
        self.db.session.commit()
        status = get_auto_fp_gate_status(review, f, settings)
        self.assertFalse(status['eligible'])
        self.assertIn('Critical', status['reason'])

    def test_auto_fp_action_uses_shared_false_positive_lifecycle(self):
        from models.dashboard import AIReview, AuditLog
        from models.native import NativeFalsePositiveFinding
        from services.ai_review_service import _maybe_auto_apply_false_positive

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, severity='High')
        review = AIReview(
            finding_id=f.id,
            status_type='AUTO_TRIAGE',
            user_email='system@ai-review',
            verdict='flagged',
            assessment='false_positive',
            confidence=0.99,
            evidence_quality='authoritative',
            reason_code='advisory_package_mismatch',
            missing_evidence_json='[]',
            parse_mode='strict_json',
            machine_verified=True,
            reasoning='Reviewed advisory names a different package.',
        )
        self.db.session.add(review)
        # ADV-22: the gate also needs today's verdict row to say mismatch.
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=f.id, verdict='mismatch'))
        self.db.session.commit()
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_FP_AUTO_APPLY_ENABLED', '1')
        settings.set('AI_FP_CONFIDENCE_THRESHOLD', '0.95')
        settings.set('AI_FP_MIN_ASSESSED_SAMPLES', '0')
        settings.set('AI_FP_MIN_PRECISION', '0')

        from services import ai_review_jobs as jobs
        job, _ = jobs.enqueue(self.db.session, finding_id=f.id, flow='AUTO_TRIAGE',
                              review_id=review.id, evidence_fingerprint=jobs.evidence_fingerprint(f))
        owner = jobs.claim_job(self.db.session, job.id)
        with patch('utils.async_sync.trigger_finding_sync') as sync:
            applied = _maybe_auto_apply_false_positive(
                self.app, self.app.config['DOJO_SERVICE'], f, review,
                job_id=job.id, job_owner=owner,
            )

        self.assertTrue(applied)
        self.db.session.refresh(f)
        self.db.session.refresh(review)
        self.assertTrue(f.false_p)
        self.assertFalse(f.active)
        self.assertTrue(review.auto_applied)
        self.assertIsNotNone(
            self.db.session.query(NativeFalsePositiveFinding)
            .filter_by(finding_id=f.id)
            .first()
        )
        self.assertIsNotNone(
            self.db.session.query(AuditLog)
            .filter_by(action='ai_false_positive_auto_applied', target_id=str(f.id))
            .first()
        )
        sync.assert_called_once_with(f.id)

    # -----------------------------------------------------------------------
    # Verdict handling
    # -----------------------------------------------------------------------

    def test_flagged_verdict_reverts_false_positive(self):
        from services.ai_review_service import _perform_review

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.false_p = True
        f.active = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response(
                       'flagged', 'This is exploitable.', flow='false_p', structured=True,
                   )):
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'not exploitable', False)

        self.db.session.refresh(f)
        self.assertFalse(f.false_p)
        self.assertTrue(f.active)

    def test_incomplete_flagged_response_cannot_revert_false_positive(self):
        """A syntactically valid but incomplete legacy response is not enough
        evidence for the destructive reversal of a developer's FP decision."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.false_p = True
        f.active = False
        self.db.session.commit()

        with patch(
            'services.ai_review_service.requests.post',
            return_value=_openrouter_response('flagged', 'This is exploitable.'),
        ):
            _perform_review(
                self.app, f.id, 'false_p', 'user@test.com', 'Test User',
                'not exploitable', False,
            )

        self.db.session.refresh(f)
        self.assertTrue(f.false_p)
        self.assertFalse(f.active)
        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertEqual(review.verdict, 'needs_review')
        self.assertFalse(review.reverted)
        self.assertIn('safety requirements', review.reasoning)

    def test_truncated_flagged_response_cannot_revert_false_positive(self):
        """Production regression: a token-truncated response exposed only the
        word 'flagged' and previously overturned the FP without reasoning."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.false_p = True
        f.active = False
        self.db.session.commit()

        truncated = MagicMock()
        truncated.status_code = 200
        truncated.json.return_value = {
            'choices': [{
                'message': {'content': '{"verdict": "flagged"'},
                'finish_reason': 'length',
            }],
        }
        with patch('services.ai_review_service.requests.post', return_value=truncated):
            _perform_review(
                self.app, f.id, 'false_p', 'user@test.com', 'Test User',
                'not exploitable', False,
            )

        self.db.session.refresh(f)
        self.assertTrue(f.false_p)
        self.assertFalse(f.active)
        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertEqual(review.verdict, 'needs_review')
        self.assertEqual(review.parse_mode, 'truncated_json')
        self.assertFalse(review.reverted)

    def test_dependency_reversal_requires_reviewed_advisory_package_match(self):
        """A model cannot self-declare enough evidence to overturn an SCA FP;
        the resolved package must also match a reviewed advisory."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(
            self.db, test.id, title='CVE-2026-13221',
            file_path='requirements.txt', line=None,
        )
        f.component_name = 'perl-base'
        f.component_version = '5.38.2-3.2ubuntu0.3'
        f.cve = 'CVE-2026-13221'
        f.false_p = True
        f.active = False
        self.db.session.commit()

        with patch(
            'services.ai_review_service.requests.post',
            return_value=_openrouter_response(
                'flagged', 'Package is affected.', flow='false_p', structured=True,
            ),
        ):
            _perform_review(
                self.app, f.id, 'false_p', 'user@test.com', 'Test User',
                'scanner mismatch', False,
            )

        self.db.session.refresh(f)
        self.assertTrue(f.false_p)
        self.assertFalse(f.active)
        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertEqual(review.verdict, 'needs_review')
        self.assertIn('reviewed advisory', review.reasoning)

    def test_flagged_verdict_revert_triggers_gitlab_sync(self):
        """Regression: the revert branch flips the finding via
        dojo_service.toggle_finding_status() directly, bypassing the route
        layer where trigger_finding_sync() is normally called — so the
        finding reopened locally but its linked GitLab issue never got told
        to reopen. Confirmed live on finding #156604."""
        from services.ai_review_service import _perform_review

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.false_p = True
        f.active = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response(
                       'flagged', 'This is exploitable.', flow='false_p', structured=True,
                   )), \
             patch('utils.async_sync.trigger_finding_sync') as mock_sync:
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'not exploitable', False)

        mock_sync.assert_called_once_with(f.id)

    def test_flagged_verdict_retained_for_sec_admin(self):
        """is_sec_admin=True must NOT revert, only mark as overridden."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.false_p = True
        f.active = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response(
                       'flagged', 'Disagree but overridden.', flow='false_p', structured=True,
                   )):
            _perform_review(self.app, f.id, 'false_p', 'secadmin@test.com', 'Sec Admin', 'accepted risk', True)

        self.db.session.refresh(f)
        self.assertTrue(f.false_p)
        self.assertFalse(f.active)

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertFalse(review.reverted)

    def test_confirmed_verdict_does_not_revert(self):
        from services.ai_review_service import _perform_review

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.risk_accepted = True
        f.active = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Agreed, low risk.')):
            _perform_review(self.app, f.id, 'risk_accepted', 'user@test.com', 'Test User', 'accepted', False)

        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)

    def test_skips_findings_without_file_path(self):
        """Findings without source or package evidence are skipped before an
        OpenRouter call. They resolve to a visible terminal scope-disabled state
        rather than being left with no record at all — in real usage
        trigger_ai_review() always pre-creates a 'pending' row before
        _perform_review runs, so leaving no record here would mean that row
        is silently abandoned at 'pending' forever (the stuck-spinner bug)."""
        from services.ai_review_service import _perform_review, VERDICT_SCOPE_DISABLED
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, file_path=None, line=None)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post') as mock_post:
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'note', False)
            mock_post.assert_not_called()

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, VERDICT_SCOPE_DISABLED)

    def test_dependency_finding_skips_gitlab_fetch_but_still_reviews(self):
        """Regression: SCA/dependency parsers (Trivy's vuln findings,
        Dependency-Check) set file_path to a manifest/image identifier that's
        never fetchable — but never set a line number, unlike genuine SAST
        findings. Attempting the GitLab fetch there was a guaranteed
        400/404 on every single interactive review. The review itself
        should still proceed (on description + note alone), just without
        wasting a doomed fetch call. Confirmed live: a flood of ~50 failed
        GitLab fetches for one product's dependency import in a few minutes."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, file_path="requirements.txt:pyjwt/2.9.0", line=None)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'ok')) as mock_post, \
             patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content') as mock_fetch:
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'note', False)
            mock_fetch.assert_not_called()
            mock_post.assert_called_once()

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, 'confirmed')

    def test_dependency_finding_with_component_metadata_uses_dependency_prompt(self):
        """SCA/dependency findings that DO carry component metadata (the
        normal case for Trivy/Dependency-Check findings, e.g. finding #165254
        in production: axios 1.13.6) must be reviewed via a CVE/package-aware
        prompt instead of the generic source-code prompt with a placeholder
        — no GitLab fetch, no wasted code-review framing for a finding type
        that was never eligible for it."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, file_path="package-lock.json?/axios:1.13.6", line=None)
        f.component_name = 'axios'
        f.component_version = '1.13.6'
        f.cve = 'CVE-2026-44495'
        self.db.session.commit()

        captured_prompt = {}
        def _capture(url, headers, json, timeout):
            captured_prompt['text'] = json['messages'][0]['content']
            return _openrouter_response('confirmed', 'Real CVE, actively exploitable.')

        with patch('services.ai_review_service.requests.post', side_effect=_capture) as mock_post, \
             patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content') as mock_fetch:
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'thought it was unused', False)
            mock_fetch.assert_not_called()
            mock_post.assert_called_once()

        self.assertIn('axios', captured_prompt['text'])
        self.assertIn('CVE-2026-44495', captured_prompt['text'])
        self.assertIn('thought it was unused', captured_prompt['text'])

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, 'confirmed')

    def test_confirmed_verdict_does_not_touch_finding_verified(self):
        """Regression: a 'confirmed' verdict used to set finding.verified=True
        directly, conflating the AI's opinion with finding.verified's actual
        meaning (CI/human attestation — this environment's scan imports set
        it blanket-true for every finding regardless of accuracy, making the
        old behavior either a no-op or, worse, misleading when AI later
        'flagged' an already-CI-verified finding without ever clearing it).
        AI's opinion now lives purely in the AIReview row / finding.html's
        separate "AI Assessment" badge — it must never write finding.verified,
        in either direction, regardless of what it was before review."""
        from services.ai_review_service import _perform_review

        test = _make_hierarchy(self.db)
        f_unverified = _make_finding(self.db, test.id, title="Unverified before review")
        f_verified = _make_finding(self.db, test.id, title="Already verified before review")
        f_verified.verified = True
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Agreed, valid finding.')):
            _perform_review(self.app, f_unverified.id, 'active', 'user@test.com', 'Test User', 'note', False)
            _perform_review(self.app, f_verified.id, 'active', 'user@test.com', 'Test User', 'note', False)

        self.db.session.refresh(f_unverified)
        self.db.session.refresh(f_verified)
        self.assertFalse(f_unverified.verified)
        self.assertTrue(f_verified.verified)

    def test_flagged_verdict_does_not_mark_finding_verified(self):
        """Regression guard: 'flagged' must not set verified — it reverts
        the FP/RA status instead (see test_flagged_verdict_reverts_false_positive)."""
        from services.ai_review_service import _perform_review

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        f.false_p = True
        f.active = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response(
                       'flagged', 'Still exploitable.', flow='false_p', structured=True,
                   )):
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'note', False)

        self.db.session.refresh(f)
        self.assertFalse(f.verified)

    # -----------------------------------------------------------------------
    # Reliability: a failed OpenRouter call must resolve to a visible
    # 'failed' state, not leave the row stuck at 'pending' forever.
    # -----------------------------------------------------------------------

    def test_openrouter_failure_marks_pending_review_as_failed(self):
        """Regression: previously _perform_review's early return on a failed
        OpenRouter call left the pre-existing 'pending' row untouched
        forever, with finding.html polling and showing a permanent spinner.
        Calls _perform_review directly (as trigger_ai_review's background
        thread would, post pending-row-creation) rather than going through
        the threading wrapper — see other tests in this file for why."""
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        # Mimic what trigger_ai_review does before spawning its thread.
        self.db.session.add(AIReview(
            finding_id=f.id, status_type='false_p', user_email='user@test.com',
            user_name='Test User', verdict='pending', reasoning='...'
        ))
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post', return_value=_openrouter_failure_response()):
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'note', False)

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, 'failed')
        self.assertTrue(review.reasoning)

    def test_unresolvable_gitlab_path_marks_pending_review_as_failed(self):
        from services.ai_review_service import _perform_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        # Simulate trigger_ai_review's pre-created pending row directly,
        # since we're calling _perform_review synchronously here.
        self.db.session.add(AIReview(
            finding_id=f.id, status_type='false_p', user_email='user@test.com',
            user_name='Test User', verdict='pending', reasoning='...'
        ))
        self.db.session.commit()

        with patch.object(self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value=None):
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'note', False)

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertEqual(review.verdict, 'failed')

    # -----------------------------------------------------------------------
    # Batch / auto-triage review (proactive review of newly-imported findings)
    # -----------------------------------------------------------------------

    def test_batch_review_confirmed_verdict_now_leaves_a_note(self):
        """Regression: _perform_batch_review used to only post a Dojo/native note
        when the AI disagreed ('flagged'). A 'confirmed' verdict wrote an
        AIReview row and an audit log entry but left the finding itself with
        no visible trace — finding.html's Notes panel only renders AI badges
        by matching against an actual note from AI-Review-Bot, so a silent
        'confirmed' review was invisible outside the global audit log."""
        from services.ai_review_service import _perform_batch_review
        from models.native import NativeNote

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Looks like a real issue.')):
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        notes = self.db.session.query(NativeNote).filter_by(finding_id=f.id).all()
        self.assertEqual(len(notes), 1)
        self.assertIn('confirmed', notes[0].entry.lower())

    def test_batch_review_flagged_verdict_still_leaves_a_note(self):
        from services.ai_review_service import _perform_batch_review
        from models.native import NativeNote

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('flagged', 'Likely a false positive.')):
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        notes = self.db.session.query(NativeNote).filter_by(finding_id=f.id).all()
        self.assertEqual(len(notes), 1)
        self.assertIn('false positive', notes[0].entry.lower())

    def test_batch_review_accepts_string_finding_ids(self):
        """Retry/import callers may provide IDs instead of mapping records."""
        from services.ai_review_service import _perform_batch_review
        from models.native import NativeNote

        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Valid finding.')):
            _perform_batch_review(self.app, [str(finding.id)], 'Prod A')

        note = self.db.session.query(NativeNote).filter_by(finding_id=finding.id).first()
        self.assertIsNotNone(note)

    def test_perform_batch_review_precreates_pending_rows_before_dispatch(self):
        """Regression: a finding with no AIReview row yet is
        indistinguishable from "never touched" to
        run_ai_review_catchup_sweep()'s eligibility query, so a sweep tick
        landing in the gap between _perform_batch_review() starting and
        the finding's real result being committed could pick up and
        re-dispatch the SAME finding a second time. Confirmed live on
        finding #172685 (2026-08-24): a scan import's batch trigger and
        the catch-up sweep (every 1 minute) both queued the same 5
        brand-new findings ~2 seconds apart, producing two independent
        AIReview rows -- and two billed LLM calls -- each."""
        from services.ai_review_service import _perform_batch_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        seen = {}

        def _fake_review(app, f_id, product_name, review_id=None, job_id=None, job_owner=None):
            # `review_id` is the row the dispatcher created for this worker;
            # workers no longer look one up. Runs in a real ThreadPoolExecutor
            # worker thread -- needs its own app context to touch db.session,
            # same as _review_one_batch_finding itself does.
            with app.app_context():
                review = self.db.session.query(AIReview).filter_by(finding_id=f_id).first()
                seen['verdict_mid_dispatch'] = review.verdict if review else None
            return 'success'

        with patch('services.ai_review_service._review_one_batch_finding', side_effect=_fake_review):
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        self.assertEqual(seen['verdict_mid_dispatch'], 'pending')

    def test_perform_batch_review_does_not_duplicate_pending_row_on_retry(self):
        """A manual retry (retry_ai_review()) already flipped the existing
        failed row to 'pending' itself before calling
        trigger_batch_ai_review() -- _perform_batch_review() must not
        insert a second pending row on top of it."""
        from services.ai_review_service import _perform_batch_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()
        self.db.session.add(AIReview(
            finding_id=f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='...', reverted=False,
        ))
        self.db.session.commit()

        with patch('services.ai_review_service._review_one_batch_finding', return_value='success'):
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        count = self.db.session.query(AIReview).filter_by(finding_id=f.id).count()
        self.assertEqual(count, 1)

    def test_skipped_finding_leaves_no_pending_placeholder_behind(self):
        """The pre-created placeholder must become a terminal scope-disabled
        record when the worker excludes the finding. Leaving it pending would
        show a permanent "AI Review in Progress" spinner."""
        from services.ai_review_service import (_review_one_batch_finding,
                                                VERDICT_SCOPE_DISABLED)
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        # No file_path, no component_name -- nothing to assess.
        f = _make_finding(self.db, test.id, file_path=None, line=None)
        self.db.session.commit()
        self.db.session.add(AIReview(
            finding_id=f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='...', reverted=False,
        ))
        self.db.session.commit()

        result = _review_one_batch_finding(self.app, f.id, 'Prod A')

        self.assertEqual(result, 'skipped')
        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, VERDICT_SCOPE_DISABLED)

    def test_batch_review_skips_dependency_findings_with_no_line(self):
        """Regression: auto-triage used to treat any non-empty file_path as
        "this is SAST, fetch and analyze the code" — but SCA/dependency
        parsers (Trivy's vuln findings, Dependency-Check) set file_path to a
        manifest/image identifier that's never fetchable and never set a
        line number. Every dependency finding in a batch burned a doomed
        GitLab fetch + an LLM call asking it to judge code reachability for
        code that was never sent — worse, an unsolicited "potential false
        positive" verdict with zero code basis. These are now skipped
        entirely rather than reviewed on guesswork.

        AI-MISSING-ROWS-01: skipped, but not erased. The row the job was
        created for stays as `not_applicable` with the reason; deleting it
        left a succeeded job pointing at no row."""
        from services.ai_review_service import _perform_batch_review, VERDICT_NOT_APPLICABLE
        from models.dashboard import AIReview, AIReviewJob

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, file_path="requirements.txt:pyjwt/2.9.0", line=None)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post') as mock_post:
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')
            mock_post.assert_not_called()

        self.db.session.expire_all()
        reviews = self.db.session.query(AIReview).filter_by(finding_id=f.id).all()
        self.assertEqual([r.verdict for r in reviews], [VERDICT_NOT_APPLICABLE])
        job = self.db.session.query(AIReviewJob).filter_by(finding_id=f.id).one()
        self.assertEqual(job.review_id, reviews[0].id)
        self.assertEqual(job.status, AIReviewJob.STATUS_MANUAL_REVIEW)

    def test_batch_review_dependency_finding_with_component_metadata_gets_reviewed(self):
        """Unlike the no-metadata case above, a dependency finding that DOES
        carry component_name/version/CVE (the normal case in production,
        e.g. #165254) must actually be reviewed via the CVE-aware dependency
        prompt — no GitLab fetch, no silent skip."""
        from services.ai_review_service import _perform_batch_review
        from models.dashboard import AIReview
        from models.native import NativeNote

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, file_path="package-lock.json?/axios:1.13.6", line=None)
        f.component_name = 'axios'
        f.component_version = '1.13.6'
        f.cve = 'CVE-2026-44495'
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Real, exploitable CVE.')) as mock_post, \
             patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content') as mock_fetch:
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')
            mock_fetch.assert_not_called()
            mock_post.assert_called_once()

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, 'confirmed')

        notes = self.db.session.query(NativeNote).filter_by(finding_id=f.id).all()
        self.assertEqual(len(notes), 1)

    def test_batch_review_confirmed_verdict_does_not_touch_finding_verified(self):
        """Same decoupling as the interactive path — the batch/auto-triage
        confirmed branch must not write finding.verified in either
        direction; that field is CI/human attestation, not AI opinion."""
        from services.ai_review_service import _perform_batch_review

        test = _make_hierarchy(self.db)
        f_unverified = _make_finding(self.db, test.id, title="Unverified before batch review")
        f_verified = _make_finding(self.db, test.id, title="Already verified before batch review")
        f_verified.verified = True
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Looks like a real issue.')):
            _perform_batch_review(self.app, [{'id': f_unverified.id}, {'id': f_verified.id}], 'Prod A')

        self.db.session.refresh(f_unverified)
        self.db.session.refresh(f_verified)
        self.assertFalse(f_unverified.verified)
        self.assertTrue(f_verified.verified)

    def test_batch_review_flagged_verdict_does_not_mark_finding_verified(self):
        from services.ai_review_service import _perform_batch_review

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('flagged', 'Likely a false positive.')):
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        self.db.session.refresh(f)
        self.assertFalse(f.verified)

    def test_batch_review_openrouter_failure_creates_failed_record(self):
        """Regression: _perform_batch_review used to `continue` silently on
        a failed OpenRouter call — no row, no note, no audit trail, no way
        to tell the finding was never actually reviewed."""
        from services.ai_review_service import _perform_batch_review
        from models.dashboard import AIReview

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post', return_value=_openrouter_failure_response()):
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        review = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(review)
        self.assertEqual(review.verdict, 'failed')
        self.assertTrue(review.reasoning)

    def test_trigger_batch_ai_review_skipped_when_globally_disabled(self):
        """Regression: trigger_batch_ai_review only ever checked for an API key,
        never the AI_REVIEW_ENABLED toggle that the interactive review path
        respects — so an admin who believed AI Review was off kept paying for
        LLM calls as long as a key was configured."""
        from services.ai_review_service import trigger_batch_ai_review

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '0')

        with patch('services.ai_review_service.threading.Thread') as mock_thread:
            trigger_batch_ai_review(self.app, [{'id': 1}], 'Prod A')
            mock_thread.assert_not_called()

    def test_trigger_batch_ai_review_runs_when_enabled(self):
        from services.ai_review_service import trigger_batch_ai_review

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')

        with patch('services.ai_review_service.threading.Thread') as mock_thread:
            trigger_batch_ai_review(self.app, [{'id': 1}], 'Prod A')
            mock_thread.assert_called_once()

    # -----------------------------------------------------------------------
    # run_ai_review_catchup_sweep — periodic safety net replacing the manual
    # "Trigger AI Review" / "Retry" buttons removed from finding.html.
    # -----------------------------------------------------------------------

    def _sweep_queue(self):
        """Run the catch-up sweep and return the durable jobs it queued.

        Round 2 (lifecycle-12 R1): the sweep no longer opens its own thread
        pool and calls the reviewers directly — it enqueues durable jobs that
        the scheduled worker claims under the deployment-wide concurrency
        ceiling. These tests are about WHICH findings the sweep selects, which
        is now visible as queue contents rather than as mock call arguments.
        """
        from services.ai_review_service import run_ai_review_catchup_sweep
        from models.dashboard import AIReviewJob

        run_ai_review_catchup_sweep(self.app)
        self.db.session.expire_all()
        return self.db.session.query(AIReviewJob).order_by(AIReviewJob.id).all()

    def _run_sweep_synchronously(self):
        """run_ai_review_catchup_sweep() dispatches its work via
        threading.Thread(target=run_sweep) (fire-and-forget in production).
        Capture that target and invoke it directly so the test observes
        the outcome deterministically instead of racing a real thread."""
        from services.ai_review_service import run_ai_review_catchup_sweep

        captured = {}

        def fake_thread(target=None, **kwargs):
            captured['target'] = target
            m = MagicMock()
            m.start = MagicMock()
            return m

        with patch('services.ai_review_service.threading.Thread', side_effect=fake_thread):
            run_ai_review_catchup_sweep(self.app)

        if 'target' in captured:
            captured['target']()
        return captured

    def test_catchup_sweep_skipped_when_globally_disabled(self):
        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '0')

        with patch('services.ai_review_service._review_one_batch_finding') as mock_review:
            self.assertEqual(self._sweep_queue(), [])
            mock_review.assert_not_called()

    def test_catchup_sweep_triggers_never_reviewed_eligible_finding(self):
        """Regression scenario: finding #165607 (jline CVE, component_name
        set, no AIReview row at all)."""
        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id, severity="High", file_path=None, line=None)
        f.component_name = "jline"
        # This production incident was an SCA dependency. A bare component
        # name alone is also a valid OS-package shape, so retain explicit
        # package evidence in this sweep test.
        f.file_path = "requirements.txt"
        self.db.session.commit()

        jobs = self._sweep_queue()
        self.assertEqual([(j.finding_id, j.flow) for j in jobs], [(f.id, 'AUTO_TRIAGE')])

    def test_catchup_sweep_retries_failed_review(self):
        from models.dashboard import AIReview

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id)
        self.db.session.commit()
        self.db.session.add(AIReview(
            finding_id=f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            verdict='failed', reasoning='boom', reverted=False,
        ))
        self.db.session.commit()

        jobs = self._sweep_queue()
        self.assertEqual([(j.finding_id, j.flow) for j in jobs], [(f.id, 'AUTO_TRIAGE')])

    def test_catchup_sweep_skips_already_resolved_or_pending_findings(self):
        from models.dashboard import AIReview

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        confirmed_f = _make_finding(self.db, test.id, title="Confirmed")
        pending_f = _make_finding(self.db, test.id, title="Pending")
        self.db.session.commit()
        self.db.session.add_all([
            AIReview(finding_id=confirmed_f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                     verdict='confirmed', reasoning='fine', reverted=False),
            AIReview(finding_id=pending_f.id, status_type='false_p', user_email='system@ai-review',
                     verdict='pending', reasoning='...', reverted=False),
        ])
        self.db.session.commit()

        with patch('services.ai_review_service._review_one_batch_finding') as mock_review:
            self.assertEqual(self._sweep_queue(), [])
            mock_review.assert_not_called()

    def test_catchup_sweep_skips_low_severity_and_ineligible_findings(self):
        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        _make_finding(self.db, test.id, title="Low severity", severity="Low")
        _make_finding(self.db, test.id, title="No source or component", severity="High", file_path=None, line=None)
        self.db.session.commit()

        with patch('services.ai_review_service._review_one_batch_finding') as mock_review:
            self.assertEqual(self._sweep_queue(), [])
            mock_review.assert_not_called()

    def test_catchup_sweep_excludes_findings_older_than_lookback_window(self):
        """A finding created before the rolling window (see
        _SWEEP_LOOKBACK_DAYS) ages out of the sweep's scope even if still
        pending -- this is what stops a one-time incident backlog from
        piling up forever instead of a human deciding what to do with it."""
        from datetime import timedelta
        from services.ai_review_service import _SWEEP_LOOKBACK_DAYS

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        old_f = _make_finding(self.db, test.id, title="Old, still pending")
        old_f.created = datetime.now(timezone.utc) - timedelta(days=_SWEEP_LOOKBACK_DAYS + 1)
        self.db.session.commit()

        with patch('services.ai_review_service._review_one_batch_finding') as mock_review:
            self.assertEqual(self._sweep_queue(), [])
            mock_review.assert_not_called()

    def test_catchup_sweep_includes_findings_within_lookback_window(self):
        """The window only excludes findings older than it -- one created
        just inside the boundary must still dispatch normally."""
        from datetime import timedelta
        from services.ai_review_service import _SWEEP_LOOKBACK_DAYS

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        recent_f = _make_finding(self.db, test.id, title="Recent, still pending")
        recent_f.created = datetime.now(timezone.utc) - timedelta(days=_SWEEP_LOOKBACK_DAYS - 1)
        self.db.session.commit()

        jobs = self._sweep_queue()
        self.assertEqual([j.finding_id for j in jobs], [recent_f.id])

    def test_catchup_sweep_groups_findings_by_product(self):
        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test_a = _make_hierarchy(self.db, product_name="Prod A")
        test_b = _make_hierarchy(self.db, product_name="Prod B")
        f_a = _make_finding(self.db, test_a.id, title="A finding")
        f_b = _make_finding(self.db, test_b.id, title="B finding")
        self.db.session.commit()

        jobs = self._sweep_queue()
        self.assertEqual(sorted(j.finding_id for j in jobs), sorted([f_a.id, f_b.id]))

    def test_catchup_sweep_opens_no_pool_of_its_own(self):
        """Regression: previously fired one trigger_batch_ai_review() call
        per product, each opening its own 4-worker pool concurrently --
        confirmed live, a sweep spanning ~20 products after an extended
        OpenRouter outage cleared briefly needed 60-80 simultaneous DB
        connections against a 15-connection pool, and a concurrently
        running scheduled job's query timed out waiting for one
        ("QueuePool limit of size 5 overflow 10 reached").

        Round 2 closes this properly rather than by capping the sweep's own
        pool: the sweep starts NO threads at all. It records durable work and
        the scheduled worker runs it under the deployment-wide ceiling, which
        is the only place a concurrency limit can actually be enforced."""
        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        for i in range(5):
            test = _make_hierarchy(self.db, product_name=f"Prod {i}")
            _make_finding(self.db, test.id, title=f"Finding {i}")
        self.db.session.commit()

        with patch('services.ai_review_service.threading.Thread') as mock_thread:
            from services.ai_review_service import run_ai_review_catchup_sweep
            run_ai_review_catchup_sweep(self.app)
            mock_thread.assert_not_called()

        from models.dashboard import AIReviewJob
        self.assertEqual(self.db.session.query(AIReviewJob).count(), 5)

    # -----------------------------------------------------------------------
    # _handle_verdict / _send_result_email
    # -----------------------------------------------------------------------

    def test_handle_verdict_reflects_true_revert_status_despite_email_step(self):
        """Regression: _send_result_email accessed product.manager, but
        NativeProduct's relationship is named product_manager — every
        interactive AI review crashed there in non-development APP_MODE
        (development short-circuits before reaching it). Because that crash
        happened AFTER the revert/note logic inside _handle_verdict, it was
        swallowed by the function's outer except and silently reported
        (False, False) regardless of what had actually happened — so a
        flagged verdict's revert never made it onto the AIReview row or into
        the audit log, even though the finding itself really was reverted."""
        from services.ai_review_service import _handle_verdict
        from models.native import NativeAppUser

        manager = NativeAppUser(username='mgr', first_name='Mgr', last_name='X', email='mgr@test.com')
        self.db.session.add(manager)

        test = _make_hierarchy(self.db, product_name="Prod B")
        f = _make_finding(self.db, test.id)
        f.false_p = True
        f.active = False
        self.db.session.commit()

        product = f.test.environment.project.product
        product.product_manager_id = manager.id
        self.db.session.commit()

        self.app.config['SETTINGS_SERVICE'].set('APP_MODE', 'production')
        dojo_service = self.app.config['DOJO_SERVICE']

        reverted, overridden = _handle_verdict(
            self.app, dojo_service, f.id, f, 'false_p', 'flagged', 'exploitable after all',
            'user@test.com', 'Test User', 'Prod B', False
        )

        self.assertTrue(reverted)
        self.assertFalse(overridden)
        self.db.session.refresh(f)
        self.assertFalse(f.false_p)
        self.assertTrue(f.active)

    # -----------------------------------------------------------------------
    # OpenRouter quota-exhaustion circuit breaker
    #
    # Regression coverage for a production incident: with no backoff, the
    # 15-minute catch-up sweep (and every per-import batch trigger) kept
    # retrying the same failed findings against an exhausted OpenRouter key
    # forever, producing ~900-980 identical "Key limit exceeded" ERROR log
    # lines per minute, all day. should_trigger_ai_review() is the single
    # choke point every AI-review call site (interactive, batch, sweep) is
    # gated through, so a cooldown recorded there is enough to pause all of
    # them together.
    # -----------------------------------------------------------------------

    def test_quota_exceeded_403_sets_cooldown(self):
        from services.ai_review_service import _call_openrouter, get_quota_cooldown_until
        from datetime import datetime, timezone

        resp = MagicMock()
        resp.status_code = 403
        resp.text = '{"error":{"message":"Key limit exceeded (monthly limit)"}}'

        self.assertIsNone(get_quota_cooldown_until())
        with patch('services.ai_review_service.requests.post', return_value=resp):
            verdict, reasoning, sub_provider = _call_openrouter("prompt", "fake-key", "some-model")

        self.assertIsNone(verdict)
        cooldown_until = get_quota_cooldown_until()
        self.assertIsNotNone(cooldown_until)
        self.assertGreater(cooldown_until, datetime.now(timezone.utc))

    def test_402_out_of_credits_sets_cooldown(self):
        """402 is OpenRouter's dedicated "this key is out of credits" status --
        unlike 403/429 it needs no keyword gate. Missing this meant every
        queued/retried job kept calling OpenRouter back-off-free once the
        balance hit zero, each attempt still holding a DB connection for its
        duration."""
        from services.ai_review_service import _call_openrouter, get_quota_cooldown_until
        from datetime import datetime, timezone

        resp = MagicMock()
        resp.status_code = 402
        resp.text = '{"error":{"message":"This request requires more credits","code":402}}'

        self.assertIsNone(get_quota_cooldown_until())
        with patch('services.ai_review_service.requests.post', return_value=resp):
            verdict, reasoning, sub_provider = _call_openrouter("prompt", "fake-key", "some-model")

        self.assertIsNone(verdict)
        cooldown_until = get_quota_cooldown_until()
        self.assertIsNotNone(cooldown_until)
        self.assertGreater(cooldown_until, datetime.now(timezone.utc))

    def test_non_quota_403_does_not_set_cooldown(self):
        """A 403 that isn't quota-related (e.g. a bad/revoked key) shouldn't
        pause every other in-flight review -- only "limit"/"quota" wording
        triggers the cooldown, so this doesn't over-generalize to every 403."""
        from services.ai_review_service import _call_openrouter, get_quota_cooldown_until

        resp = MagicMock()
        resp.status_code = 403
        resp.text = '{"error":{"message":"Invalid API key"}}'

        with patch('services.ai_review_service.requests.post', return_value=resp):
            _call_openrouter("prompt", "fake-key", "some-model")

        self.assertIsNone(get_quota_cooldown_until())

    def test_should_trigger_ai_review_false_during_cooldown(self):
        from services.ai_review_service import should_trigger_ai_review, _set_quota_cooldown

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        self.assertTrue(should_trigger_ai_review())

        _set_quota_cooldown("test")
        self.assertFalse(should_trigger_ai_review())

    def test_should_trigger_ai_review_true_after_cooldown_expires(self):
        from services.ai_review_service import should_trigger_ai_review, AI_REVIEW_QUOTA_COOLDOWN_SETTING
        from datetime import datetime, timezone, timedelta

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        self.app.config['SETTINGS_SERVICE'].set(AI_REVIEW_QUOTA_COOLDOWN_SETTING, past)

        self.assertTrue(should_trigger_ai_review())

    def test_successful_call_clears_stale_cooldown(self):
        """Once the key works again, a successful call clears the cooldown
        immediately instead of leaving reviews paused until the timer runs
        out on its own."""
        from services.ai_review_service import _call_openrouter, _set_quota_cooldown, get_quota_cooldown_until

        _set_quota_cooldown("test")
        self.assertIsNotNone(get_quota_cooldown_until())

        with patch('services.ai_review_service.requests.post', return_value=_openrouter_response('confirmed')):
            verdict, _, _sub_provider = _call_openrouter("prompt", "fake-key", "some-model")

        self.assertEqual(verdict, 'confirmed')
        self.assertIsNone(get_quota_cooldown_until())

    def test_catchup_sweep_skips_dispatch_during_cooldown(self):
        """The 5-minute catch-up sweep must also back off -- it's gated
        through the same should_trigger_ai_review() check at the top of
        run_ai_review_catchup_sweep(), so this confirms that wiring rather
        than a separate mechanism."""
        from services.ai_review_service import run_ai_review_catchup_sweep, _set_quota_cooldown

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        _set_quota_cooldown("test")

        with patch('threading.Thread') as mock_thread:
            run_ai_review_catchup_sweep(self.app)
            mock_thread.assert_not_called()

    # -----------------------------------------------------------------------
    # Queue/summary logging -- "what's queued" and "how many succeeded" were
    # previously invisible: the only log line was a pre-dispatch count, with
    # no way to tell afterward whether the batch actually finished cleanly.
    # -----------------------------------------------------------------------

    # SEC-10 (1): the reasoning of a failed review is shown on the finding page; it never carries exception text.

    def _failed_reasoning(self, finding_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        review = (self.db.session.query(AIReview).filter_by(finding_id=finding_id)
                  .order_by(AIReview.id.desc()).first())
        self.assertEqual(review.verdict, 'failed')
        return review.reasoning

    def test_a_batch_review_that_cannot_be_saved_shows_a_reference_not_the_exception(self):
        from services.ai_review_service import _review_one_batch_finding
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()
        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Looks fine.')), \
             patch('services.ai_review_service._log_ai_audit',
                   side_effect=RuntimeError(f'UPDATE ai_review SET x = {FAKE_SECRET}')), \
             captured_logs() as logs:
            result = _review_one_batch_finding(self.app, f.id, 'Prod A', 'fake-key', 'some-model')
        self.assertEqual(result, 'failed')
        assert_hidden(self, self._failed_reasoning(f.id), logs,
                      contains='Internal error while saving the review result')

    def test_an_interactive_review_that_cannot_be_saved_shows_a_reference_not_the_exception(self):
        from services.ai_review_service import _perform_review
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()
        with patch('services.ai_review_service.requests.post', return_value=_openrouter_response('confirmed')), \
             patch('services.ai_review_service._log_ai_audit',
                   side_effect=RuntimeError(f'UPDATE ai_review SET x = {FAKE_SECRET}')), \
             captured_logs() as logs:
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'note', False)
        assert_hidden(self, self._failed_reasoning(f.id), logs,
                      contains='Internal error while saving the review result')

    def test_review_one_batch_finding_returns_success_on_successful_review(self):
        from services.ai_review_service import _review_one_batch_finding

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Looks fine.')):
            result = _review_one_batch_finding(self.app, f.id, 'Prod A', 'fake-key', 'some-model')

        self.assertEqual(result, 'success')

    def test_review_one_batch_finding_returns_skipped_when_finding_missing(self):
        from services.ai_review_service import _review_one_batch_finding

        result = _review_one_batch_finding(self.app, 999999, 'Prod A', 'fake-key', 'some-model')
        self.assertEqual(result, 'skipped')

    def test_review_one_batch_finding_returns_not_applicable_when_nothing_to_assess(self):
        """No source line and no component metadata -- nothing to review.
        AI-MISSING-ROWS-01: reported as `not_applicable` (run_job then resolves
        the row and the job together), no longer 'skipped' with the row deleted."""
        from services.ai_review_service import _review_one_batch_finding, OUTCOME_NOT_APPLICABLE

        test = _make_hierarchy(self.db)
        f = self._zap_finding(test)
        self.db.session.commit()

        result = _review_one_batch_finding(self.app, f.id, 'Prod A', 'fake-key', 'some-model')
        self.assertEqual(result, OUTCOME_NOT_APPLICABLE)

    def _zap_finding(self, test):
        """A DAST result (ZAP): no path, no line, no package. A bare SARIF finding with no path is classified as an OS
        package and stops at the AI scope check, before the branch these tests are about."""
        from models.native import NativeScanTool
        self.db.session.get(NativeScanTool, test.scan_tool_id).name = 'ZAP Scan'
        f = _make_finding(self.db, test.id, title='Content Security Policy (CSP) Header Not Set',
                          severity='Medium', file_path='', line=None)
        f.dast_evidence = {'uri': 'https://app.example.test/login', 'method': 'GET'}
        self.db.session.flush()
        return f

    def _pending_row(self, finding_id, status_type):
        from models.dashboard import AIReview
        row = AIReview(finding_id=finding_id, status_type=status_type, user_email='u@test.com',
                       verdict='pending', reverted=False)
        self.db.session.add(row)
        self.db.session.flush()
        return row.id

    def _pending_flows(self, finding_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        return sorted(r.status_type for r in self.db.session.query(AIReview)
                      .filter_by(finding_id=finding_id, verdict='pending').all())

    def test_a_not_applicable_run_deletes_no_row(self):
        """AI-MISSING-ROWS-01: nothing to assess no longer deletes the run's own
        AUTO_TRIAGE placeholder (the job would then point at no row), and a
        person's false_p review pending on the same finding stays too."""
        from services.ai_review_service import _review_one_batch_finding, OUTCOME_NOT_APPLICABLE

        test = _make_hierarchy(self.db)
        f = self._zap_finding(test)
        self._pending_row(f.id, 'AUTO_TRIAGE')
        self._pending_row(f.id, 'false_p')
        self.db.session.commit()

        result = _review_one_batch_finding(self.app, f.id, 'Prod A', 'fake-key', 'some-model')

        self.assertEqual(result, OUTCOME_NOT_APPLICABLE)
        self.assertEqual(self._pending_flows(f.id), ['AUTO_TRIAGE', 'false_p'])

    def test_clearing_a_placeholder_with_its_own_review_id_clears_only_that_row(self):
        """`_clear_pending_placeholder` (now only for a finding that is gone)
        deletes the run's own row and never a person's pending decision."""
        from services.ai_review_service import _clear_pending_placeholder

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, file_path=None, line=None)
        own = self._pending_row(f.id, 'AUTO_TRIAGE')
        self._pending_row(f.id, 'risk_accepted')
        self.db.session.commit()

        _clear_pending_placeholder(f.id, own)

        self.assertEqual(self._pending_flows(f.id), ['risk_accepted'])

    def test_clearing_a_placeholder_without_a_review_id_clears_only_auto_triage_rows(self):
        from services.ai_review_service import _clear_pending_placeholder

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, file_path=None, line=None)
        self._pending_row(f.id, 'AUTO_TRIAGE')
        self._pending_row(f.id, 'false_p')
        self.db.session.commit()

        _clear_pending_placeholder(f.id, None)

        self.assertEqual(self._pending_flows(f.id), ['false_p'])

    def test_review_one_batch_finding_returns_failed_when_gitlab_path_unresolvable(self):
        from services.ai_review_service import _review_one_batch_finding

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch.object(self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value=None):
            result = _review_one_batch_finding(self.app, f.id, 'Prod A', 'fake-key', 'some-model')

        self.assertEqual(result, 'failed')

    def test_review_one_batch_finding_returns_failed_on_llm_call_failure(self):
        from services.ai_review_service import _review_one_batch_finding

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_failure_response()):
            result = _review_one_batch_finding(self.app, f.id, 'Prod A', 'fake-key', 'some-model')

        self.assertEqual(result, 'failed')

    def test_log_batch_summary_counts_each_outcome(self):
        from services.ai_review_service import _log_batch_summary

        f_ids = [1, 2, 3, 4, 5]
        results = ['success', 'success', 'failed', 'skipped', 'success']
        with self.assertLogs('services.ai_review_service', level='INFO') as cm:
            _log_batch_summary("AI Review: Test batch complete", f_ids, results)

        self.assertTrue(any(
            "5 queued, 3 succeeded, 1 failed, 1 skipped" in line for line in cm.output
        ))

    def test_perform_batch_review_logs_queue_and_summary(self):
        from services.ai_review_service import _perform_batch_review

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Looks fine.')):
            with self.assertLogs('services.ai_review_service', level='INFO') as cm:
                _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        joined = "\n".join(cm.output)
        self.assertIn(f"Batch queue for Prod A", joined)
        self.assertIn(str(f.id), joined)
        self.assertIn("1 queued, 1 succeeded, 0 failed, 0 skipped", joined)

    def test_catchup_sweep_logs_queue_and_summary_counts(self):
        from services.ai_review_service import run_ai_review_catchup_sweep

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test_a = _make_hierarchy(self.db, product_name="Prod A")
        test_b = _make_hierarchy(self.db, product_name="Prod B")
        f_ok = _make_finding(self.db, test_a.id, title="Will succeed")
        f_bad = _make_finding(self.db, test_b.id, title="Will fail")
        self.db.session.commit()
        # Captured as plain ints before dispatch -- the mock below runs in a
        # real ThreadPoolExecutor worker thread (only _review_one_batch_finding
        # itself pushes its own app context; a lambda closing over the ORM
        # objects would re-touch db.session from that thread on attribute
        # access after commit()'s default expire_on_commit, which needs a
        # Flask app context that worker thread doesn't have).
        ok_id, bad_id = f_ok.id, f_bad.id

        with self.assertLogs('services.ai_review_service', level='INFO') as cm:
            self._sweep_queue()

        joined = "\n".join(cm.output)
        self.assertIn("Catch-up sweep queue", joined)
        self.assertIn(str(ok_id), joined)
        self.assertIn(str(bad_id), joined)
        # Round 2: the sweep's own summary is what it QUEUED. What each job then
        # produced is the worker's outcome and is recorded on the job row, not
        # invented by the sweep on the strength of a return value it no longer
        # sees.
        self.assertIn("queued 2 durable job(s)", joined)

    def test_catchup_sweep_summarizes_os_exclusions_instead_of_one_line_each(self):
        """OS-source-type findings never get a review row, so they never leave
        the sweep's `eligible` set -- confirmed live: this produced one INFO
        line per OS finding, every tick, forever (thousands of lines/minute
        on a catalog with a large OS-package share). The sweep now logs one
        summary count instead of a line per finding."""
        from services.ai_review_service import run_ai_review_catchup_sweep

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        keeper = _make_finding(self.db, test.id, title="Will queue")
        os_findings = [
            _make_finding(self.db, test.id, title=f"OS pkg {i}")
            for i in range(5)
        ]
        for f in os_findings:
            f.tags = ['os-package']
        self.db.session.commit()

        with self.assertLogs('services.ai_review_service', level='INFO') as cm:
            run_ai_review_catchup_sweep(self.app)

        joined = "\n".join(cm.output)
        self.assertNotIn("has OS source type", joined,
                         "per-finding OS-exclusion line leaked into INFO — should be one summary line")
        self.assertIn("5 excluded (OS source type or project opted out)", joined)
        self.assertIn(str(keeper.id), joined)

    def test_catchup_sweep_logs_a_summary_even_when_everything_is_excluded(self):
        """The queue-summary line only fires when something gets queued.
        Before this fix, a tick where every eligible finding was OS-type
        produced per-finding INFO spam and then nothing else -- no line
        explained why the queue stayed empty."""
        from services.ai_review_service import run_ai_review_catchup_sweep

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        os_findings = [
            _make_finding(self.db, test.id, title=f"OS pkg {i}")
            for i in range(3)
        ]
        for f in os_findings:
            f.tags = ['os-package']
        self.db.session.commit()

        with self.assertLogs('services.ai_review_service', level='INFO') as cm:
            run_ai_review_catchup_sweep(self.app)

        joined = "\n".join(cm.output)
        self.assertNotIn("has OS source type", joined)
        self.assertIn("3 finding(s) out of scope", joined)

    def test_catchup_sweep_dispatches_large_within_window_backlog_in_full(self):
        """No total-count ceiling anymore -- the rolling lookback window
        (_SWEEP_LOOKBACK_DAYS) is the only thing bounding what the sweep
        will pick up. A large-but-recent pending set must dispatch in
        full, not get sliced, deferred, or refused."""
        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        total = 75
        for i in range(total):
            _make_finding(self.db, test.id, title=f"Finding {i}")
        self.db.session.commit()

        jobs = self._sweep_queue()
        self.assertEqual(len(jobs), total)

    def test_catchup_sweep_skips_when_previous_tick_still_running(self):
        """run_ai_review_catchup_sweep() dispatches into a background thread
        and returns immediately, so APScheduler's own overlap protection
        never sees the real work in flight -- _sweep_in_progress is the
        standalone guard that must stop a new tick from starting while a
        sweep slower than the scheduler interval is still going, or every
        eligible finding gets dispatched again on top of the first pass."""
        import services.ai_review_service as ai_review_module
        from services.ai_review_service import run_ai_review_catchup_sweep

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        _make_finding(self.db, test.id)
        self.db.session.commit()

        ai_review_module._sweep_in_progress = True
        try:
            with patch('services.ai_review_service.threading.Thread') as mock_thread:
                with self.assertLogs('services.ai_review_service', level='INFO') as cm:
                    run_ai_review_catchup_sweep(self.app)
                mock_thread.assert_not_called()
            self.assertIn("still running from a previous tick", "\n".join(cm.output))
        finally:
            ai_review_module._sweep_in_progress = False

    def test_catchup_sweep_releases_lock_after_completion(self):
        """Once a tick's dispatched thread finishes, the guard must clear so
        the next scheduled tick can run -- otherwise a single slow sweep
        would permanently wedge every future catch-up run."""
        import services.ai_review_service as ai_review_module

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service._review_one_batch_finding', return_value='success'):
            self._run_sweep_synchronously()

        self.assertFalse(ai_review_module._sweep_in_progress)

    # -----------------------------------------------------------------------
    # Multi-Provider Failover & OpenRouter Provider Routing
    # -----------------------------------------------------------------------

    def test_google_ai_studio_successful_call(self):
        from services.ai_review_service import _call_google_ai_studio

        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            'candidates': [{'content': {'parts': [{'text': '{"verdict": "confirmed", "reasoning": "Vulnerable code."}'}]}}]
        }

        with patch('services.ai_review_service.requests.post', return_value=resp) as mock_post:
            verdict, reasoning, sub_provider = _call_google_ai_studio("test prompt", "fake-google-key", "gemini-2.0-flash")

        self.assertEqual(verdict, 'confirmed')
        self.assertEqual(reasoning, 'Vulnerable code.')
        sent_url = mock_post.call_args.args[0]
        self.assertTrue(sent_url.endswith('/gemini-2.0-flash:generateContent'), sent_url)
        # GOOGLE-KEY-LOG: the key travels in Google's header, never in the URL a requests error would name.
        self.assertNotIn('fake-google-key', sent_url)
        self.assertNotIn('key=', sent_url)
        self.assertEqual(mock_post.call_args.kwargs['headers']['x-goog-api-key'], 'fake-google-key')

    def test_google_ai_studio_connection_error_never_logs_the_key_on_the_review_path(self):
        """GOOGLE-KEY-LOG: a requests ConnectionError names the URL. The review path (`_call_llm` ->
        `_call_google_ai_studio`, not quiet) logged that text, and with it the key."""
        import requests
        from services.ai_review_service import _call_llm
        from tests.leak_helpers import FAKE_SECRET, captured_logs

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENROUTER_ENABLED', '0')
        settings.set('GOOGLE_AI_STUDIO_API_KEY', FAKE_SECRET)
        settings.set('GOOGLE_AI_STUDIO_MODEL', 'gemini-2.0-flash')
        error = requests.exceptions.ConnectionError(
            "HTTPSConnectionPool(host='generativelanguage.googleapis.com', port=443): Max retries exceeded with "
            f"url: /v1beta/models/gemini-2.0-flash:generateContent?key={FAKE_SECRET}")

        with patch('services.ai_review_service.requests.post', side_effect=error) as mock_post, \
                captured_logs(level=10) as logs:
            verdict, _reasoning, _model = _call_llm("test prompt")

        self.assertIsNone(verdict)
        mock_post.assert_called()
        self.assertTrue(any('Google AI Studio call failed (ConnectionError)' in line for line in logs), logs)
        self.assertFalse([line for line in logs if FAKE_SECRET in line])
        self.assertNotIn(FAKE_SECRET, mock_post.call_args.args[0])
        self.assertEqual(mock_post.call_args.kwargs['headers']['x-goog-api-key'], FAKE_SECRET)

    def test_custom_endpoint_connection_error_never_logs_the_endpoint_query(self):
        """GOOGLE-KEY-LOG, the same leak on the custom provider: an administrator's endpoint may carry a token in its
        query, and a requests error names the path and query."""
        import requests
        from services.ai_review_service import _request_custom_openai_compatible
        from tests.leak_helpers import FAKE_SECRET, captured_logs

        endpoint = f'https://llm.example.com/v1/chat/completions?code={FAKE_SECRET}'
        error = requests.exceptions.ConnectTimeout(
            f"HTTPSConnectionPool(host='llm.example.com', port=443): Max retries exceeded with "
            f"url: /v1/chat/completions?code={FAKE_SECRET}")

        with patch('services.ai_review_service.requests.post', side_effect=error), \
                captured_logs(level=10) as logs:
            reply = _request_custom_openai_compatible('p', 'sk-test', 'm', endpoint)

        self.assertIsNone(reply)
        self.assertTrue(any('Custom OpenAI-compatible call failed (ConnectTimeout)' in line for line in logs), logs)
        self.assertFalse([line for line in logs if FAKE_SECRET in line])

    def test_google_ai_studio_429_sets_provider_cooldown(self):
        from services.ai_review_service import _call_google_ai_studio, get_quota_cooldown_until
        from datetime import datetime, timezone

        resp = MagicMock()
        resp.status_code = 429
        resp.text = '{"error":{"message":"Resource has been exhausted (e.g. check quota)."}}'

        self.assertIsNone(get_quota_cooldown_until('GOOGLE_AI_STUDIO'))
        with patch('services.ai_review_service.requests.post', return_value=resp):
            verdict, reasoning, sub_provider = _call_google_ai_studio("prompt", "fake-key", "gemini-2.0-flash")

        self.assertIsNone(verdict)
        cooldown = get_quota_cooldown_until('GOOGLE_AI_STUDIO')
        self.assertIsNotNone(cooldown)
        self.assertGreater(cooldown, datetime.now(timezone.utc))
        # OpenRouter cooldown must remain untouched
        self.assertIsNone(get_quota_cooldown_until('OPENROUTER'))

    def test_openrouter_provider_routing_payload(self):
        from services.ai_review_service import _call_openrouter

        routing_cfg = {
            'order': 'Together, Fireworks',
            'sort': 'price',
            'allow_fallbacks': '1',
            'ignore': 'DeepInfra',
        }

        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            'choices': [{'message': {'content': '{"verdict": "flagged", "reasoning": "False positive."}'}}]
        }

        with patch('services.ai_review_service.requests.post', return_value=resp) as mock_post:
            verdict, reasoning, sub_provider = _call_openrouter("prompt", "fake-key", "some-model", routing_config=routing_cfg)

        self.assertEqual(verdict, 'flagged')
        sent_payload = mock_post.call_args.kwargs['json']
        self.assertIn('provider', sent_payload)
        self.assertEqual(sent_payload['provider']['order'], ['Together', 'Fireworks'])
        self.assertEqual(sent_payload['provider']['sort'], 'price')
        self.assertTrue(sent_payload['provider']['allow_fallbacks'])
        self.assertEqual(sent_payload['provider']['ignore'], ['DeepInfra'])

    def test_openrouter_empty_routing_config_omits_provider_key(self):
        """Constraint: if every routing setting is blank/unset, the payload
        must stay byte-for-byte what it was before this feature -- no
        `provider` key at all, not even one with defaults filled in."""
        from services.ai_review_service import _call_openrouter

        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            'choices': [{'message': {'content': '{"verdict": "confirmed", "reasoning": "Fine."}'}}]
        }

        with patch('services.ai_review_service.requests.post', return_value=resp) as mock_post:
            _call_openrouter("prompt", "fake-key", "some-model", routing_config={
                'order': None, 'sort': None, 'allow_fallbacks': None, 'ignore': None,
            })
        self.assertNotIn('provider', mock_post.call_args.kwargs['json'])

        with patch('services.ai_review_service.requests.post', return_value=resp) as mock_post:
            _call_openrouter("prompt", "fake-key", "some-model", routing_config=None)
        self.assertNotIn('provider', mock_post.call_args.kwargs['json'])

    def test_call_openrouter_returns_sub_provider_from_response(self):
        """OpenRouter names the actual upstream backend it routed the
        request to (StreamLake, Baidu, etc.) in the response body -- this
        is the whole reason OPENROUTER_PROVIDER_ORDER/_SORT/_IGNORE exist,
        and it must reach the logs/model_used, not get silently dropped
        alongside the rest of the response."""
        from services.ai_review_service import _call_openrouter

        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            'provider': 'StreamLake',
            'usage': {'prompt_tokens': 500, 'completion_tokens': 300, 'total_tokens': 800},
            'choices': [{'message': {'content': '{"verdict": "confirmed", "reasoning": "Fine."}'}}],
        }

        with patch('services.ai_review_service.requests.post', return_value=resp):
            verdict, reasoning, sub_provider = _call_openrouter("prompt", "fake-key", "some-model")

        self.assertEqual(verdict, 'confirmed')
        self.assertEqual(sub_provider, 'StreamLake')

    def test_call_llm_dispatches_to_openrouter_first(self):
        from services.ai_review_service import _call_llm

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENAI_API_KEY', 'sk-or-test')
        settings.set('GOOGLE_AI_STUDIO_API_KEY', 'aiza-test')

        with patch('services.ai_review_service._call_openrouter', return_value=('confirmed', 'OpenRouter reasoning', 'StreamLake')) as mock_or, \
             patch('services.ai_review_service._call_google_ai_studio') as mock_google:
            verdict, reasoning, model_used = _call_llm("test prompt")

        self.assertEqual(verdict, 'confirmed')
        self.assertEqual(reasoning, 'OpenRouter reasoning')
        self.assertTrue(model_used.startswith('openrouter:'))
        self.assertIn('via StreamLake', model_used)
        mock_or.assert_called_once()
        mock_google.assert_not_called()

    def test_call_llm_fails_over_to_google_ai_studio(self):
        from services.ai_review_service import _call_llm, DEFAULT_GOOGLE_DECISION_MODEL

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENAI_API_KEY', 'sk-or-test')
        settings.set('GOOGLE_AI_STUDIO_API_KEY', 'aiza-test')
        settings.set('GOOGLE_AI_STUDIO_MODEL', 'gemini-2.0-flash')

        with patch('services.ai_review_service._call_openrouter', return_value=(None, None, None)) as mock_or, \
             patch('services.ai_review_service._call_google_ai_studio', return_value=('flagged', 'Gemini reasoning', None)) as mock_google:
            verdict, reasoning, model_used = _call_llm("test prompt")

        self.assertEqual(verdict, 'flagged')
        self.assertEqual(reasoning, 'Gemini reasoning')
        self.assertEqual(model_used, f'google-ai-studio:{DEFAULT_GOOGLE_DECISION_MODEL}')
        mock_or.assert_called_once()
        mock_google.assert_called_once()

    def test_call_llm_uses_custom_openai_compatible_provider_by_priority(self):
        from services.ai_review_service import _call_llm

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENROUTER_ENABLED', '0')
        settings.set('CUSTOM_OPENAI_ENABLED', '1')
        settings.set('CUSTOM_OPENAI_API_KEY', 'sk-mia-test')
        settings.set('CUSTOM_OPENAI_ENDPOINT', 'https://api.mia.example/v1/chat/completions')
        settings.set('CUSTOM_OPENAI_MODEL', 'gemma-4-31B-it')
        settings.set('CUSTOM_OPENAI_MAX_TOKENS', '7000')
        settings.set('CUSTOM_OPENAI_PRIORITY', '1')

        with patch('services.ai_review_service._call_custom_openai_compatible', return_value=('confirmed', 'MIA reasoning', None)) as mock_custom:
            verdict, reasoning, model_used = _call_llm('test prompt')

        self.assertEqual((verdict, reasoning), ('confirmed', 'MIA reasoning'))
        self.assertEqual(model_used, 'custom-openai:gemma-4-31B-it')
        mock_custom.assert_called_once_with(
            'test prompt',
            'sk-mia-test',
            'gemma-4-31B-it',
            'https://api.mia.example/v1/chat/completions',
            max_tokens=7000,
        )

    def test_custom_openai_request_uses_configured_max_tokens(self):
        from services.ai_review_service import _call_custom_openai_compatible

        response = _openrouter_response('confirmed', structured=True)
        with patch('services.ai_review_service.requests.post', return_value=response) as mock_post:
            result = _call_custom_openai_compatible(
                'test prompt',
                'sk-test',
                'qwen3.8-27b-fp8',
                'https://api.example/v1/chat/completions',
                max_tokens=7200,
            )

        self.assertEqual(result.verdict, 'confirmed')
        self.assertEqual(mock_post.call_args.kwargs['json']['max_tokens'], 7200)

    def test_custom_openai_request_defaults_invalid_max_tokens_to_6000(self):
        from services.ai_review_service import _call_custom_openai_compatible

        response = _openrouter_response('confirmed', structured=True)
        with patch('services.ai_review_service.requests.post', return_value=response) as mock_post:
            _call_custom_openai_compatible(
                'test prompt',
                'sk-test',
                'qwen3.8-27b-fp8',
                'https://api.example/v1/chat/completions',
                max_tokens='not-a-number',
            )

        self.assertEqual(mock_post.call_args.kwargs['json']['max_tokens'], 6000)

    def test_call_llm_direct_google_when_openrouter_disabled(self):
        from services.ai_review_service import _call_llm, DEFAULT_GOOGLE_DECISION_MODEL

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENROUTER_ENABLED', '0')
        settings.set('OPENAI_API_KEY', 'sk-or-test')
        settings.set('GOOGLE_AI_STUDIO_API_KEY', 'aiza-test')

        with patch('services.ai_review_service._call_openrouter') as mock_or, \
             patch('services.ai_review_service._call_google_ai_studio', return_value=('confirmed', 'Gemini direct', None)) as mock_google:
            verdict, reasoning, model_used = _call_llm("test prompt")

        self.assertEqual(verdict, 'confirmed')
        self.assertEqual(model_used, f'google-ai-studio:{DEFAULT_GOOGLE_DECISION_MODEL}')
        mock_or.assert_not_called()
        mock_google.assert_called_once()

    def test_should_trigger_ai_review_multi_provider_availability(self):
        from services.ai_review_service import should_trigger_ai_review, _set_quota_cooldown

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_REVIEW_ENABLED', '1')
        settings.set('OPENAI_API_KEY', 'sk-or-test')
        settings.set('GOOGLE_AI_STUDIO_API_KEY', 'aiza-test')

        # Both configured and outside cooldown -> True
        self.assertTrue(should_trigger_ai_review())

        # Put OpenRouter in cooldown -> True (because Google AI Studio is available)
        _set_quota_cooldown('OPENROUTER', 'Monthly limit')
        self.assertTrue(should_trigger_ai_review())

        # Put Google AI Studio in cooldown -> False (all available providers in cooldown)
        _set_quota_cooldown('GOOGLE_AI_STUDIO', 'Resource exhausted')
        self.assertFalse(should_trigger_ai_review())

    # -----------------------------------------------------------------------
    # INT-03 part 6: the licence is part of the one gate (K1 = 2, K3 = 1).
    # The licence states themselves: tests/test_int_03_licence_effects.py.
    # -----------------------------------------------------------------------

    def _licence_flag(self, value):
        """SECOPS_LICENCE_REQUIRED for this test only (None: unset)."""
        from services import licence_service
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        if value is None:
            os.environ.pop(licence_service.REQUIRED_ENV, None)
        else:
            os.environ[licence_service.REQUIRED_ENV] = value

    def test_without_a_licence_or_the_flag_every_call_site_runs_as_before(self):
        """No licence installed and SECOPS_LICENCE_REQUIRED unset: every installation today. The licence says yes,
        and the batch trigger, the catch-up sweep and an interactive review dispatch exactly as they did."""
        from services import licence_service
        from services.ai_review_service import _perform_review, should_trigger_ai_review, trigger_batch_ai_review

        self._licence_flag(None)
        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id)
        self.db.session.commit()
        self.assertEqual(licence_service.licence_status()['status'], 'not_installed')
        self.assertTrue(licence_service.allows('ai_review'))
        self.assertTrue(should_trigger_ai_review())
        self.assertTrue(should_trigger_ai_review(f.id))

        with patch('threading.Thread') as thread:
            trigger_batch_ai_review(self.app, [{'id': f.id}], 'Prod A')
        thread.assert_called_once()
        self.assertEqual([(j.finding_id, j.flow) for j in self._sweep_queue()], [(f.id, 'AUTO_TRIAGE')])
        with patch('services.ai_review_service.requests.post', return_value=_openrouter_response('confirmed')) as post:
            _perform_review(self.app, f.id, 'false_p', 'user@test.com', 'Test User', 'note', False)
        post.assert_called_once()

    def test_a_licence_that_does_not_allow_ai_review_stops_every_call_site(self):
        """The flag set and no licence installed: the licence is required and missing, so the gate is closed. The
        batch trigger starts nothing, the sweep queues nothing, a review already dispatched sends nothing out and is
        not marked failed; once the licence allows it again, the sweep takes the finding it left."""
        from models.dashboard import AIReview
        from services import licence_service
        from services.ai_review_service import _perform_review, should_trigger_ai_review, trigger_batch_ai_review

        self._licence_flag('true')
        test = _make_hierarchy(self.db, product_name="Prod A")
        waiting = _make_finding(self.db, test.id, title="SQLi A")
        in_flight = _make_finding(self.db, test.id, title="SQLi B", line=20)
        self.db.session.commit()
        self.assertFalse(should_trigger_ai_review())
        self.assertFalse(should_trigger_ai_review(waiting.id))

        with patch('threading.Thread') as thread:
            trigger_batch_ai_review(self.app, [{'id': waiting.id}], 'Prod A')
        thread.assert_not_called()
        self.assertEqual(self._sweep_queue(), [])
        with patch('services.ai_review_service.requests.post') as post:
            _perform_review(self.app, in_flight.id, 'false_p', 'user@test.com', 'Test User', 'note', False)
        post.assert_not_called()
        self.assertNotIn('failed', [r.verdict for r in self.db.session.query(AIReview).filter_by(
            finding_id=in_flight.id)])

        os.environ.pop(licence_service.REQUIRED_ENV)
        self.assertTrue(should_trigger_ai_review())
        self.assertIn((waiting.id, 'AUTO_TRIAGE'), [(j.finding_id, j.flow) for j in self._sweep_queue()])

    def test_perform_batch_review_works_with_openrouter_disabled(self):
        """Regression: _perform_batch_review() (the per-import trigger path)
        used to hard-require an OpenRouter key before dispatching anything,
        which would have silently no-opped every new-scan auto-triage batch
        when running Google-AI-Studio-only. It must dispatch to
        _review_one_batch_finding() regardless, and let _call_llm() inside
        that resolve the actual provider."""
        from services.ai_review_service import _perform_batch_review

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENROUTER_ENABLED', '0')
        settings.set('GOOGLE_AI_STUDIO_API_KEY', 'aiza-test')
        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        with patch('services.ai_review_service._review_one_batch_finding', return_value='success') as mock_review:
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        # The dispatcher hands each worker the id of the row it created,
        # instead of the worker looking one up and possibly finding a newer
        # decision's row (lifecycle-06 R2).
        mock_review.assert_called_once_with(self.app, f.id, 'Prod A', review_id=ANY,
                                           job_id=ANY, job_owner=ANY)

    def test_catchup_sweep_works_with_openrouter_disabled(self):
        """Regression: run_ai_review_catchup_sweep() used to hard-require an
        OpenRouter key before dispatching anything, even though
        should_trigger_ai_review() at its top already confirmed Google AI
        Studio alone was enough to proceed."""
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_REVIEW_ENABLED', '1')
        settings.set('OPENROUTER_ENABLED', '0')
        settings.set('GOOGLE_AI_STUDIO_API_KEY', 'aiza-test')
        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        jobs = self._sweep_queue()
        self.assertEqual([(j.finding_id, j.flow) for j in jobs], [(f.id, 'AUTO_TRIAGE')])

    def test_catchup_sweep_retries_failed_interactive_review_via_perform_review(self):
        """Regression: a false_p/risk_accepted-origin AIReview stuck at
        verdict='failed' had NO automatic recovery path -- the sweep's
        eligibility query required active=True, but marking a finding as
        false_p/risk_accepted always sets active=False, so it could never
        appear here. Confirmed live: such a finding just stays false_p
        forever unless a human notices and clicks the manual retry button.
        Must now dispatch through _perform_review() (the interactive
        pipeline, correct prompt + revert-on-disagree support) with the
        ORIGINAL analyst's identity, not _review_one_batch_finding()."""
        from models.dashboard import AIReview
        from models.native import NativeFinding

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id)
        f.active = False
        f.false_p = True
        self.db.session.commit()
        self.db.session.add(AIReview(
            finding_id=f.id, status_type='false_p', user_email='analyst@test.com',
            user_name='Original Analyst', verdict='failed', reasoning='boom', reverted=False,
        ))
        self.db.session.commit()

        jobs = self._sweep_queue()

        # The job carries the flow, so the worker runs the INTERACTIVE pipeline
        # (correct prompt, revert-on-disagree) and does so with the ORIGINAL
        # analyst's identity — not the sweep's, and not the auto-triage path.
        self.assertEqual(len(jobs), 1)
        job = jobs[0]
        self.assertEqual(job.flow, 'false_p')
        self.assertEqual(job.finding_id, f.id)
        self.assertEqual(job.user_email, 'analyst@test.com')
        self.assertEqual(job.user_name, 'Original Analyst')
        self.assertFalse(job.is_sec_admin)

    def test_catchup_sweep_does_not_redispatch_resolved_interactive_review(self):
        """Sanity check on the broadened active=True OR false_p=True OR
        risk_accepted=True eligibility filter: a false_p finding whose
        interactive review already succeeded must not get re-dispatched
        just because it's no longer 'active'."""
        from models.dashboard import AIReview

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        test = _make_hierarchy(self.db, product_name="Prod A")
        f = _make_finding(self.db, test.id)
        f.active = False
        f.false_p = True
        self.db.session.commit()
        self.db.session.add(AIReview(
            finding_id=f.id, status_type='false_p', user_email='analyst@test.com',
            user_name='Original Analyst', verdict='confirmed', reasoning='Agreed.', reverted=False,
        ))
        self.db.session.commit()

        with patch('services.ai_review_service._perform_review') as mock_interactive, \
             patch('services.ai_review_service._review_one_batch_finding') as mock_batch:
            captured = self._run_sweep_synchronously()

        self.assertNotIn('target', captured)
        mock_interactive.assert_not_called()
        mock_batch.assert_not_called()

    # ------------------------------------------------------------------
    # Scan-snippet fallback (SAST findings on products with no GitLab map)
    # ------------------------------------------------------------------

    def test_extract_snippet_reads_escaped_html_code_block(self):
        """The SARIF parser stores the snippet as an escaped <pre><code> block.

        It must come back as source, not as entities: the LLM is being asked
        what the file contains, and `&lt;script&gt;` is not what it contains.
        """
        from services.ai_review_service import _extract_snippet_from_description

        desc = ('<p>XSS</p><h4>Vulnerable Code (<code>t.html:3</code>)</h4>'
                '<pre><code class="language-html">&lt;img src=x onerror=go()&gt;</code></pre>')
        self.assertEqual(_extract_snippet_from_description(desc),
                         '<img src=x onerror=go()>')

    def test_extract_snippet_still_reads_legacy_markdown_fence(self):
        """Findings imported before the HTML format must keep working."""
        from services.ai_review_service import _extract_snippet_from_description

        desc = "Open redirect\n\n```python\nreturn redirect(request.referrer)\n```"
        self.assertEqual(_extract_snippet_from_description(desc),
                         'return redirect(request.referrer)')

    def test_extract_snippet_returns_none_without_a_code_block(self):
        from services.ai_review_service import _extract_snippet_from_description

        self.assertIsNone(_extract_snippet_from_description("just prose"))
        self.assertIsNone(_extract_snippet_from_description(None))

    def test_scan_snippet_prompt_says_the_file_was_not_read(self):
        """A three-line scanner fragment must not be announced as the file.

        Saying "Source revision: <commit>" over it tells the model it is
        looking at the file at that commit, which is how a confident false
        positive gets produced from code nobody fetched.
        """
        from services.ai_review_service import _build_prompt
        from services.source_provenance import EVIDENCE_SCAN_SNIPPET, resolve_source_ref

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        prompt = _build_prompt(f, "return redirect(request.referrer)", 'false_p',
                               'Test User', 'note',
                               source_ref=resolve_source_ref(f),
                               source_retrieved=False,
                               evidence=EVIDENCE_SCAN_SNIPPET)
        self.assertIn('SOURCE FILE NOT AVAILABLE', prompt)
        self.assertIn('only the fragment the scanner', prompt)
        self.assertNotIn('Source revision:', prompt)

    def test_scan_snippet_is_not_numbered_as_absolute_file_lines(self):
        """The fragment starts at the match, not at line 1.

        Numbering it from 1 labels every line wrongly, and whenever the
        fragment is longer than finding.line it also points '>>>' at an
        unrelated line instead of failing visibly.
        """
        from services.ai_review_service import _format_code_context_with_line_numbers
        from services.source_provenance import EVIDENCE_SCAN_SNIPPET

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, line=3)
        self.db.session.commit()

        fragment = "a = 1\nb = 2\nc = 3\nd = 4\ne = 5"
        context, _ = _format_code_context_with_line_numbers(
            f, fragment, evidence=EVIDENCE_SCAN_SNIPPET)

        self.assertIn('SCANNER MATCH FRAGMENT', context)
        self.assertNotIn('>>>', context)
        self.assertNotIn('   1 |', context)
        self.assertIn('c = 3', context)

    def test_full_file_still_gets_line_numbers_and_target_marker(self):
        from services.ai_review_service import _format_code_context_with_line_numbers

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, line=3)
        self.db.session.commit()

        context, _ = _format_code_context_with_line_numbers(
            f, "a = 1\nb = 2\nc = 3\nd = 4\ne = 5")
        self.assertIn('>>>    3 | c = 3', context)

    def test_scan_snippet_cannot_overturn_a_human_decision(self):
        """The reversal guard's whole job.

        A verdict formed on the scanner's own fragment is not evidence that
        the human was wrong about the surrounding code, which was never read.
        """
        from services.ai_review_service import _guard_interactive_reversal, LLMReviewResult
        from services.source_provenance import (
            EVIDENCE_SCAN_SNIPPET, EVIDENCE_FILE, resolve_source_ref)

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.commit()

        metadata = {
            'parse_mode': 'strict_json', 'schema_valid': True,
            'assessment': 'reject_false_positive', 'confidence': 0.99,
            'evidence_quality': 'authoritative', 'reason_code': 'exploitable',
            'evidence': ['line 10'],
        }
        ref = resolve_source_ref(f)

        snippet_only = _guard_interactive_reversal(
            LLMReviewResult('flagged', 'The FP is unsound.', 'model', dict(metadata)),
            'false_p', finding=f,
            source_state={'required': True, 'retrieved': False, 'ref': ref,
                          'evidence': EVIDENCE_SCAN_SNIPPET})
        self.assertEqual(snippet_only.verdict, 'needs_review')
        self.assertIn("scanner's matched fragment", snippet_only.reasoning)
        self.assertTrue(snippet_only.metadata.get('safety_blocked_reversal'))

        # The same verdict backed by the actual file at the scanned commit is
        # allowed through, so the guard is refusing the evidence, not the flow.
        from_file = _guard_interactive_reversal(
            LLMReviewResult('flagged', 'The FP is unsound.', 'model', dict(metadata)),
            'false_p', finding=f,
            source_state={'required': True, 'retrieved': True, 'ref': ref,
                          'evidence': EVIDENCE_FILE})
        self.assertEqual(from_file.verdict, 'flagged')

    def test_structured_sca_fix_version_can_support_fp_reversal_without_advisory_match(self):
        """Scanner-owned installed/fixed versions are evidence in their own right.

        GitHub advisory lookup can legitimately return ``insufficient_identity``
        for a newly published CVE. That must not turn a strict, corroborated
        rejection back into ``needs_review`` when the scan record itself says
        ``starlette 1.0.0 -> fixed in 1.0.1``.
        """
        from services.ai_review_service import _guard_interactive_reversal, LLMReviewResult

        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id, title='starlette - CVE-2026-48710',
                                file_path='Python', line=None)
        finding.component_name = 'starlette'
        finding.component_version = '1.0.0'
        finding.mitigation = '1.0.1'
        finding.cve = 'CVE-2026-48710'
        self.db.session.commit()

        metadata = {
            'parse_mode': 'strict_json', 'schema_valid': True,
            'assessment': 'reject_false_positive', 'confidence': 0.95,
            'evidence_quality': 'corroborated', 'reason_code': 'affected_version',
            'evidence': [{'claim': '1.0.0 is below fixed version 1.0.1'}],
            'missing_evidence': [],
        }
        guarded = _guard_interactive_reversal(
            LLMReviewResult('flagged', 'The installed version is affected.', 'model', metadata),
            'false_p', finding=finding,
            advisory_evidence={
                'lookup_status': 'insufficient_identity', 'package_match': None,
                'ecosystem': None,
            })

        self.assertEqual(guarded.verdict, 'flagged')

    def test_unstructured_sca_mitigation_still_requires_advisory_match(self):
        from services.ai_review_service import _guard_interactive_reversal, LLMReviewResult

        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id, file_path='Python', line=None)
        finding.component_name = 'starlette'
        finding.component_version = '1.0.0'
        finding.mitigation = 'Investigate and upgrade when appropriate.'
        self.db.session.commit()
        metadata = {
            'parse_mode': 'strict_json', 'schema_valid': True,
            'assessment': 'reject_false_positive', 'confidence': 0.99,
            'evidence_quality': 'corroborated', 'reason_code': 'affected_version',
            'evidence': ['scanner output'], 'missing_evidence': [],
        }

        guarded = _guard_interactive_reversal(
            LLMReviewResult('flagged', 'Possibly affected.', 'model', metadata),
            'false_p', finding=finding,
            advisory_evidence={'lookup_status': 'insufficient_identity'})

        self.assertEqual(guarded.verdict, 'needs_review')
        self.assertIn('reviewed advisory', guarded.reasoning)

    def test_migration_requeues_existing_scanner_version_blocked_fp_review(self):
        from models.dashboard import AIReview, AIReviewJob
        from services.migration_service import _migrate_109_requeue_scanner_version_fp_reviews

        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id, title='starlette - CVE-2026-48710',
                                file_path='Python', line=None)
        finding.component_name = 'starlette'
        finding.component_version = '1.0.0'
        finding.mitigation = '1.0.1'
        finding.cve = 'CVE-2026-48710'
        finding.false_p = True
        finding.active = False
        review = AIReview(
            finding_id=finding.id, status_type='false_p', user_email='analyst@test',
            verdict='needs_review', assessment='insufficient_evidence', confidence=0.95,
            evidence_quality='corroborated', reason_code='insufficient_evidence',
            parse_mode='strict_json',
            missing_evidence_json='["dependency package was not matched by a reviewed advisory"]',
        )
        self.db.session.add(review)
        self.db.session.flush()
        job = AIReviewJob(
            finding_id=finding.id, flow='false_p', review_id=review.id,
            decision_ref='', evidence_fingerprint='fp-174499',
            status=AIReviewJob.STATUS_MANUAL_REVIEW, is_sec_admin=False,
        )
        self.db.session.add(job)
        self.db.session.commit()

        _migrate_109_requeue_scanner_version_fp_reviews(self.app)

        self.db.session.refresh(review)
        self.db.session.refresh(job)
        self.assertEqual(review.verdict, 'needs_review',
                         'the original result is immutable audit history')
        self.assertEqual(job.status, AIReviewJob.STATUS_QUEUED)
        self.assertIsNone(job.finished_at)
        replacement = self.db.session.get(AIReview, job.review_id)
        self.assertNotEqual(replacement.id, review.id)
        self.assertEqual(replacement.verdict, 'pending')

    # ------------------------------------------------------------------
    # Google generation config
    # ------------------------------------------------------------------

    def test_thinking_budget_only_sent_to_flash_tiers(self):
        """thinkingBudget=0 is a Flash-only switch.

        The Pro tiers have a floor rather than a switch and reject 0, and
        Gemini 3 replaced the knob with thinkingLevel — sending it there is an
        INVALID_ARGUMENT, i.e. every review fails.
        """
        from services import ai_review_service as ars

        seen = {}

        def fake_post(url, **kwargs):
            seen['payload'] = kwargs.get('json')
            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = {'candidates': [{'content': {'parts': [
                {'text': '{"verdict": "needs_review", "reasoning": "x"}'}]}}]}
            return resp

        with patch.object(ars.requests, 'post', side_effect=fake_post):
            ars._call_google_ai_studio('p', 'k', model='gemini-2.5-flash')
            self.assertEqual(
                seen['payload']['generationConfig'].get('thinkingConfig'),
                {'thinkingBudget': 0})

            ars._call_google_ai_studio('p', 'k', model='gemini-2.5-pro')
            self.assertNotIn('thinkingConfig', seen['payload']['generationConfig'])

            ars._call_google_ai_studio('p', 'k', model='gemini-3-pro-preview')
            self.assertNotIn('thinkingConfig', seen['payload']['generationConfig'])

    def test_civic_integrity_category_is_not_sent(self):
        """It is rejected by the 2.5+ models, which fails the call, not the filter."""
        from services import ai_review_service as ars

        seen = {}

        def fake_post(url, **kwargs):
            seen['payload'] = kwargs.get('json')
            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = {'candidates': [{'content': {'parts': [
                {'text': '{"verdict": "needs_review", "reasoning": "x"}'}]}}]}
            return resp

        with patch.object(ars.requests, 'post', side_effect=fake_post):
            ars._call_google_ai_studio('p', 'k', model='gemini-2.5-flash')

        cats = [s['category'] for s in seen['payload']['safetySettings']]
        self.assertNotIn('HARM_CATEGORY_CIVIC_INTEGRITY', cats)
        self.assertIn('HARM_CATEGORY_DANGEROUS_CONTENT', cats)

    def test_prompts_are_not_logged_without_an_explicit_opt_in(self):
        """The prompt carries this project's source code, and APP_MODE is
        'development' by default — so 'not production' must not be enough."""
        from services.ai_review_service import _prompt_logging_enabled

        settings = self.app.config.get('SETTINGS_SERVICE')
        self.assertFalse(_prompt_logging_enabled(settings))
        settings.set('AI_REVIEW_LOG_PROMPTS', 'true')
        self.assertTrue(_prompt_logging_enabled(settings))
        settings.set('AI_REVIEW_LOG_PROMPTS', 'false')
        self.assertFalse(_prompt_logging_enabled(settings))
        self.assertFalse(_prompt_logging_enabled(None))

    def test_dependency_identity_registry_probe_fallback_success(self):
        """When resolve_ecosystem_and_package cannot determine ecosystem for a bare
        component name (e.g. DOMPurify in finding #212696), registry probe fallback
        must resolve the exact ecosystem and package name, update tags, and pass
        them to advisory evidence collection."""
        from services.ai_review_service import _dependency_identity_and_evidence

        test = _make_hierarchy(self.db)
        f = _make_finding(
            self.db,
            test.id,
            file_path="swagger-ui-bundle.js",
            line=None,
        )
        f.component_name = "DOMPurify"
        f.component_version = "3.3.2"
        f.cve = "CVE-2026-41239"
        f.tags = ["sca", "source:trivy"]
        self.db.session.commit()

        with patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem') as mock_probe:
            mock_probe.return_value = ('npm', 'dompurify')
            evidence = _dependency_identity_and_evidence(f)

            mock_probe.assert_called_once_with('DOMPurify', '3.3.2')
            self.assertEqual(evidence['ecosystem'], 'npm')
            self.assertEqual(evidence['finding_package'], 'dompurify')
            self.assertIn('ecosystem:npm', f.tags)

        # The tag only earns its keep if the NEXT review can read it back, so
        # assert it reached the DATABASE, not just the in-memory object:
        # `assertIn(..., f.tags)` above passes even when nothing is ever written.
        #
        # `no_autoflush` stops the SELECT below from flushing the pending
        # change itself, so what it reads is what the code under test actually
        # wrote. Note what this does and does not prove: removing the tag write
        # fails this test, removing the explicit flush does not -- the function's
        # own later queries autoflush it anyway. The assertion guards the
        # persistence contract, not one particular flush call.
        self.db.session.expire_all()
        with self.db.session.no_autoflush:
            persisted = self.db.session.execute(
                text('SELECT tags FROM n_finding WHERE id = :fid'), {'fid': f.id}
            ).scalar()
        self.assertIsNotNone(persisted, 'finding row disappeared')
        self.assertIn('ecosystem:npm', persisted,
                      'the probed ecosystem must be written to the database, '
                      'otherwise every later review pays the registry round-trip again')

    def test_dependency_identity_registry_probe_fallback_collision_or_not_found(self):
        """When the registry probe finds 0 or >1 matches, it returns (None, None),
        preserving conservative insufficient_identity behavior without guessing."""
        from services.ai_review_service import _dependency_identity_and_evidence

        test = _make_hierarchy(self.db)
        f = _make_finding(
            self.db,
            test.id,
            file_path="unknown.bin",
            line=None,
        )
        f.component_name = "ambiguous-lib"
        f.component_version = "1.0.0"
        f.cve = "CVE-2026-11111"
        f.tags = []
        self.db.session.commit()

        with patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem') as mock_probe:
            mock_probe.return_value = (None, None)
            evidence = _dependency_identity_and_evidence(f)

            mock_probe.assert_called_once_with('ambiguous-lib', '1.0.0')
            self.assertIsNone(evidence['ecosystem'])
            self.assertEqual(evidence['lookup_status'], 'insufficient_identity')
            self.assertNotIn('ecosystem:None', f.tags)

    def test_dependency_identity_registry_probe_not_called_when_ecosystem_already_known(self):
        """When resolve_ecosystem_and_package already resolves the ecosystem from
        file_path hints or name format, the registry probe is not called."""
        from services.ai_review_service import _dependency_identity_and_evidence

        test = _make_hierarchy(self.db)
        f = _make_finding(
            self.db,
            test.id,
            file_path="package-lock.json",
            line=None,
        )
        f.component_name = "express"
        f.component_version = "4.18.2"
        f.cve = "CVE-2026-22222"
        self.db.session.commit()

        with patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem') as mock_probe:
            evidence = _dependency_identity_and_evidence(f)
            mock_probe.assert_not_called()
            self.assertEqual(evidence['ecosystem'], 'npm')

    def test_dependency_identity_registry_probe_exception_fails_safe(self):
        """Network timeouts or unexpected errors in probe registries must not crash AI review."""
        from services.ai_review_service import _dependency_identity_and_evidence
        import requests

        test = _make_hierarchy(self.db)
        f = _make_finding(
            self.db,
            test.id,
            file_path="unknown.bin",
            line=None,
        )
        f.component_name = "timeout-lib"
        f.component_version = "2.0.0"
        f.cve = "CVE-2026-33333"
        self.db.session.commit()

        with patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem', side_effect=requests.exceptions.ConnectTimeout("network timeout")):
            evidence = _dependency_identity_and_evidence(f)
            self.assertIsNone(evidence['ecosystem'])
            self.assertEqual(evidence['lookup_status'], 'insufficient_identity')


class Migration125TestCase(unittest.TestCase):
    """Migration 125 backfill: corrects rows written before _apply_structured_result
    stopped trusting the model's own 'authoritative' self-report. setUp's
    run_migrations already applies 125 once against an empty table, so these
    rows are inserted afterward and the migration is invoked directly."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _review(self, finding_id, **kw):
        from models.dashboard import AIReview
        defaults = dict(status_type='AUTO_TRIAGE', user_email='system@ai-review', verdict='flagged',
                        assessment='false_positive', confidence=1.0, parse_mode='strict_json',
                        reason_code='advisory_package_mismatch', evidence_quality='authoritative',
                        machine_verified=False)
        defaults.update(kw)
        r = AIReview(finding_id=finding_id, **defaults)
        self.db.session.add(r)
        return r

    def test_corrects_unverified_rows_leaves_backed_and_unrelated_rows_alone_and_reruns_clean(self):
        from models.dashboard import AIReview
        from services.migration_service import _migrate_125_correct_unverified_authoritative_mismatch_labels

        bad = self._review(1)
        backed = self._review(2, machine_verified=True)
        other_reason = self._review(3, reason_code='sink_reachable')
        already_downgraded = self._review(4, evidence_quality='inferred')
        self.db.session.commit()

        _migrate_125_correct_unverified_authoritative_mismatch_labels(self.app)

        self.db.session.refresh(bad)
        self.db.session.refresh(backed)
        self.db.session.refresh(other_reason)
        self.db.session.refresh(already_downgraded)
        self.assertEqual(bad.evidence_quality, 'inferred')
        self.assertEqual(backed.evidence_quality, 'authoritative')
        self.assertEqual(other_reason.evidence_quality, 'authoritative')
        self.assertEqual(already_downgraded.evidence_quality, 'inferred')

        # Idempotent: nothing left to correct on a second run.
        _migrate_125_correct_unverified_authoritative_mismatch_labels(self.app)
        self.db.session.refresh(bad)
        self.assertEqual(bad.evidence_quality, 'inferred')


if __name__ == '__main__':
    unittest.main()
