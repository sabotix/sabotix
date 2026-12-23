"""
Lifecycle 06 — AI scope enforcement and safe result application.

Two independent failures are covered here.

**Scope.** ``ai_review_enabled`` is a per-environment / per-project /
per-product opt-out, and it was only ever consulted by the routes that
dispatch an interactive review. The batch (auto-triage) pipeline, the
catch-up sweep and every queued worker went straight to the model with the
project's source code in the prompt, so switching AI review off for a project
stopped nothing that was already queued and nothing that arrived through an
import. It also failed open: a finding whose environment chain could not be
resolved, or a settings backend that raised, resolved to "enabled".

**Safe application.** A review takes as long as a source fetch plus a model
call, and results were written to "whichever AIReview row for this finding is
pending right now" — so a slow answer landed on a newer decision's placeholder.
The revert path then deleted *every* FP/RA mapping the finding had and swept
any container left empty, erasing decisions the model had never been shown,
including approved risk acceptances whose other findings were untouched.
"""
import os
import sys
import json
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _llm_response(verdict, reasoning="Looks fine.", *, flow='AUTO_TRIAGE', structured=True):
    resp = MagicMock()
    resp.status_code = 200
    content = {'verdict': verdict, 'reasoning': reasoning}
    if structured:
        assessments = {
            'AUTO_TRIAGE': {'confirmed': 'valid_finding', 'flagged': 'false_positive',
                            'needs_review': 'insufficient_evidence'},
            'false_p': {'confirmed': 'uphold_false_positive', 'flagged': 'reject_false_positive',
                        'needs_review': 'insufficient_evidence'},
            'risk_accepted': {'confirmed': 'uphold_risk_acceptance', 'flagged': 'reject_risk_acceptance',
                              'needs_review': 'insufficient_evidence'},
        }
        content.update({
            'assessment': assessments[flow][verdict],
            'confidence': 0.99,
            'evidence_quality': 'authoritative',
            'reason_code': 'valid_affected_component',
            'evidence': [{'claim': 'Still exploitable.', 'source': 'review context'}],
            'missing_evidence': [],
        })
    resp.json.return_value = {
        'choices': [{'message': {'content': json.dumps(content)}, 'finish_reason': 'stop'}]
    }
    return resp

from tests import pg_support


class Lifecycle06TestCase(unittest.TestCase):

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

        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        self.settings.set('AI_REVIEW_ENABLED', '1')

        self.gitlab_patch = patch.object(
            self.app.config['GITLAB_SERVICE'], 'get_file_content', return_value="print('hello')")
        self.gitlab_patch.start()
        self.dojo_patch = patch.object(
            self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value='group/proj-a')
        self.dojo_patch.start()
        self.db.session.commit()

        import services.ai_review_service as _mod
        _mod._sweep_in_progress = False

    def tearDown(self):
        self.gitlab_patch.stop()
        self.dojo_patch.stop()
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------

    def _hierarchy(self, product_name="Prod A"):
        from models.native import (NativeProduct, NativeProject, NativeEngagement,
                                   NativeEnvironment, NativeScanTool, NativeTest)
        pt = NativeProduct(name=f"Type for {product_name}")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name=product_name, prod_type_id=pt.id)
        self.db.session.add(prod); self.db.session.flush()
        eng = NativeEngagement(name=f"Eng for {product_name}", product_id=prod.id)
        self.db.session.add(eng); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=eng.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name=f"SARIF for {product_name}")
        self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        self.db.session.commit()
        return {'product_type': pt, 'project': prod, 'environment': env, 'test': test}

    def _finding(self, test_id, **kw):
        from models.native import NativeFinding
        kw.setdefault('title', 'SQLi')
        kw.setdefault('severity', 'High')
        kw.setdefault('file_path', 'app.py')
        kw.setdefault('line', 10)
        kw.setdefault('active', True)
        kw.setdefault('risk_level', 'medium')
        f = NativeFinding(test_id=test_id, date=date.today(), **kw)
        self.db.session.add(f); self.db.session.commit()
        return f

    def _pending(self, finding_id, status_type='AUTO_TRIAGE'):
        from models.dashboard import AIReview
        r = AIReview(finding_id=finding_id, status_type=status_type,
                     user_email='system@ai-review', user_name='AI-Review-Bot',
                     verdict='pending', reasoning='...', reverted=False)
        self.db.session.add(r); self.db.session.commit()
        return r

    def _reviews(self, finding_id):
        from models.dashboard import AIReview
        # The workers commit from their own app context; drop anything this
        # session is still holding before reading their results back.
        self.db.session.expire_all()
        return (self.db.session.query(AIReview)
                .filter_by(finding_id=finding_id)
                .order_by(AIReview.id.asc()).all())

    # =====================================================================
    # Scope resolution — fail-closed
    # =====================================================================

    def test_project_opt_out_blocks_the_finding(self):
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self.assertTrue(finding_ai_scope_allows(f.id))

        h['project'].ai_review_enabled = False
        self.db.session.commit()
        self.assertFalse(finding_ai_scope_allows(f.id))

    def test_environment_override_beats_project_in_both_directions(self):
        """The hierarchy is an override chain, not an AND — a project opt-out
        must still be overridable per environment, and vice versa."""
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id)

        h['project'].ai_review_enabled = False
        h['environment'].ai_review_enabled = True
        self.db.session.commit()
        self.assertTrue(finding_ai_scope_allows(f.id))

        h['project'].ai_review_enabled = True
        h['environment'].ai_review_enabled = False
        self.db.session.commit()
        self.assertFalse(finding_ai_scope_allows(f.id))

    def test_product_portfolio_opt_out_is_inherited(self):
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        h['product_type'].ai_review_enabled = False
        self.db.session.commit()
        self.assertFalse(finding_ai_scope_allows(f.id))

    def test_missing_finding_resolves_to_disabled_not_enabled(self):
        """Used to return True: 'we cannot find it' was read as consent."""
        from services.ai_review_service import finding_ai_scope_allows
        self.assertFalse(finding_ai_scope_allows(999999))

    def test_broken_environment_chain_resolves_to_disabled(self):
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        h['environment'].product_id = None
        self.db.session.commit()
        self.assertFalse(finding_ai_scope_allows(f.id))

    def test_scope_lookup_error_is_fail_closed(self):
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        broken = MagicMock()
        broken.get.side_effect = RuntimeError("database is gone")
        self.assertFalse(finding_ai_scope_allows(f.id, session=broken))

    def test_settings_lookup_error_is_fail_closed(self):
        from services.ai_review_service import should_trigger_ai_review
        broken = MagicMock()
        broken.get.side_effect = RuntimeError("settings backend down")
        with patch.dict(self.app.config, {'SETTINGS_SERVICE': broken}):
            self.assertFalse(should_trigger_ai_review())

    def test_explicit_os_source_type_blocks_ai_review(self):
        """Findings explicitly classified as source_type='os' are excluded from AI review."""
        from models.dashboard import FindingClassification
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self.db.session.add(FindingClassification(finding_id=f.id, source_type='os'))
        self.db.session.commit()
        self.assertFalse(finding_ai_scope_allows(f.id))

    def test_explicit_package_source_type_allows_ai_review(self):
        """Findings explicitly classified as source_type='package' are allowed into AI review."""
        from models.dashboard import FindingClassification
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self.db.session.add(FindingClassification(finding_id=f.id, source_type='package'))
        self.db.session.commit()
        self.assertTrue(finding_ai_scope_allows(f.id))

    def test_os_package_tag_blocks_ai_review(self):
        """Findings tagged with 'os-package' (e.g. Trivy OS package) are excluded from AI review."""
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id, tags=['trivy', 'os-package'], file_path='ubuntu:22.04', line=None)
        self.assertFalse(finding_ai_scope_allows(f.id))

    def test_a_cyclonedx_library_is_in_ai_review_scope_and_a_cyclonedx_os_package_is_not(self):
        """PARSE-12 follow-up: a CycloneDX finding has no path, so the inference called every one `os` and kept them all
        out. The parser's own tag decides now: a library (`sca`) is reviewed like any dependency finding, an OS
        package (`os-package`) is not."""
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        library = self._finding(h['test'].id, tags=['cyclonedx', 'sca'], file_path='', line=None,
                                component_name='log4j-core')
        os_package = self._finding(h['test'].id, tags=['cyclonedx', 'os-package'], file_path='', line=None,
                                   component_name='libc6')
        self.assertTrue(finding_ai_scope_allows(library.id))
        self.assertFalse(finding_ai_scope_allows(os_package.id))

    def test_auto_classified_os_blocks_ai_review(self):
        """A container OS-level finding without a source line auto-classifying as OS is excluded."""
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id, file_path='myapp:latest', line=None, component_name='libc6')
        self.assertFalse(finding_ai_scope_allows(f.id))

    def test_auto_classified_package_allows_ai_review(self):
        """A dependency finding auto-classifying as package is allowed into AI review."""
        from services.ai_review_service import finding_ai_scope_allows
        h = self._hierarchy()
        f = self._finding(h['test'].id, file_path='requirements.txt', line=None, component_name='flask')
        self.assertTrue(finding_ai_scope_allows(f.id))

    # =====================================================================
    # Zero outbound calls when disabled
    # =====================================================================

    def test_batch_worker_makes_no_call_for_an_opted_out_project(self):
        from services.ai_review_service import _review_one_batch_finding
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self._pending(f.id)
        h['project'].ai_review_enabled = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post') as post:
            result = _review_one_batch_finding(self.app, f.id, 'Prod A')

        post.assert_not_called()
        self.assertEqual(result, 'skipped')

    def test_batch_worker_does_not_even_fetch_source_when_disabled(self):
        """The GitLab fetch happens before the prompt is built; an opted-out
        project's source must not be pulled either."""
        from services.ai_review_service import _review_one_batch_finding
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self._pending(f.id)
        h['environment'].ai_review_enabled = False
        self.db.session.commit()

        with patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content') as fetch, \
             patch('services.ai_review_service.requests.post') as post:
            _review_one_batch_finding(self.app, f.id, 'Prod A')

        fetch.assert_not_called()
        post.assert_not_called()

    def test_interactive_worker_makes_no_call_for_an_opted_out_project(self):
        from services.ai_review_service import _perform_review
        h = self._hierarchy()
        f = self._finding(h['test'].id, false_p=True, active=False)
        self._pending(f.id, 'false_p')
        h['project'].ai_review_enabled = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post') as post:
            result = _perform_review(self.app, f.id, 'false_p', 'u@t.com', 'U', '', False)

        post.assert_not_called()
        self.assertEqual(result, 'skipped')
        self.db.session.refresh(f)
        self.assertTrue(f.false_p, "an unreviewed decision must be left exactly as the human made it")

    def test_disabling_after_queueing_stops_the_queued_call(self):
        """The switch is checked at the outbound boundary, not only when the
        work was queued — this is the whole point of the task."""
        from services.ai_review_service import _review_one_batch_finding, VERDICT_SCOPE_DISABLED
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self._pending(f.id)

        # Queued while enabled; switched off while the worker is between the
        # queue and its model call.
        def _turn_off(*a, **kw):
            self.settings.set('AI_REVIEW_ENABLED', '0')
            return "print('hello')"

        with patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content', side_effect=_turn_off), \
             patch('services.ai_review_service.requests.post') as post:
            result = _review_one_batch_finding(self.app, f.id, 'Prod A')

        post.assert_not_called()
        self.assertEqual(result, 'skipped')
        rows = self._reviews(f.id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].verdict, VERDICT_SCOPE_DISABLED)

    def test_out_of_scope_row_is_not_requeued_by_the_sweep(self):
        """A 'failed' row is what the sweep replays. An opted-out finding must
        not land there, or every tick re-queues (and re-logs) it forever."""
        from services.ai_review_service import (run_ai_review_catchup_sweep,
                                                _review_one_batch_finding, VERDICT_SCOPE_DISABLED)
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self._pending(f.id)
        h['project'].ai_review_enabled = False
        self.db.session.commit()

        _review_one_batch_finding(self.app, f.id, 'Prod A')
        self.assertEqual(self._reviews(f.id)[0].verdict, VERDICT_SCOPE_DISABLED)

        with patch('services.ai_review_service.threading.Thread') as thread:
            run_ai_review_catchup_sweep(self.app)
        thread.assert_not_called()

    def test_sweep_skips_opted_out_findings_entirely(self):
        from services.ai_review_service import run_ai_review_catchup_sweep
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        h['project'].ai_review_enabled = False
        self.db.session.commit()

        with patch('services.ai_review_service.threading.Thread') as thread:
            run_ai_review_catchup_sweep(self.app)
        thread.assert_not_called()

    def test_batch_dispatch_drops_opted_out_findings_before_creating_rows(self):
        from services.ai_review_service import _perform_batch_review
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        h['project'].ai_review_enabled = False
        self.db.session.commit()

        with patch('services.ai_review_service.requests.post') as post:
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        post.assert_not_called()
        self.assertEqual(self._reviews(f.id), [],
                         "no placeholder should be written for a finding that will never be reviewed")

    def test_enabled_project_still_reaches_the_model(self):
        """The guard must not become a blanket refusal."""
        from services.ai_review_service import _review_one_batch_finding
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        self._pending(f.id)

        with patch('services.ai_review_service.requests.post',
                   return_value=_llm_response('confirmed')) as post:
            result = _review_one_batch_finding(self.app, f.id, 'Prod A')

        self.assertEqual(result, 'success')
        self.assertTrue(post.called)

    # =====================================================================
    # Results belong to the decision that was reviewed
    # =====================================================================

    def test_result_does_not_land_on_a_newer_pending_row(self):
        """A newer decision replaced the pending row mid-review; the older
        answer must not be written onto it."""
        from services.ai_review_service import _review_one_batch_finding, VERDICT_SUPERSEDED
        from models.dashboard import AIReview
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        old_row = self._pending(f.id)
        old_id = old_row.id

        def _replace_row(*a, **kw):
            # What trigger_ai_review() does when a human toggles the finding
            # while an auto-triage review is in flight.
            self.db.session.query(AIReview).filter_by(id=old_id).delete()
            self.db.session.add(AIReview(
                finding_id=f.id, status_type='false_p', user_email='u@t.com',
                user_name='U', verdict='pending', reasoning='...', reverted=False))
            self.db.session.commit()
            return "print('hello')"

        with patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content', side_effect=_replace_row), \
             patch('services.ai_review_service.requests.post',
                   return_value=_llm_response('flagged')):
            result = _review_one_batch_finding(self.app, f.id, 'Prod A')

        self.assertEqual(result, 'skipped')
        rows = self._reviews(f.id)
        interactive = [r for r in rows if r.status_type == 'false_p']
        self.assertEqual(len(interactive), 1)
        self.assertEqual(interactive[0].verdict, 'pending',
                         "the interactive review's own row must still be awaiting its own answer")
        self.assertTrue(any(r.verdict == VERDICT_SUPERSEDED for r in rows),
                        "the discarded answer should still be on record")

    def test_auto_triage_and_interactive_do_not_collide(self):
        """Both flows pending for the same finding: each answer resolves its
        own row, and neither is read as the other's verdict."""
        from services.ai_review_service import _review_one_batch_finding, VERDICT_SUPERSEDED
        from models.dashboard import AIReview
        h = self._hierarchy()
        f = self._finding(h['test'].id)
        auto_row = self._pending(f.id, 'AUTO_TRIAGE')
        auto_id = auto_row.id
        interactive_row = self._pending(f.id, 'false_p')
        interactive_id = interactive_row.id

        with patch('services.ai_review_service.requests.post',
                   return_value=_llm_response('confirmed')):
            _review_one_batch_finding(self.app, f.id, 'Prod A')

        # _pending_review_id picks the newest pending row, so the auto-triage
        # worker must not have resolved the interactive one on its behalf.
        auto = self.db.session.get(AIReview, auto_id)
        interactive = self.db.session.get(AIReview, interactive_id)
        resolved = [r for r in (auto, interactive) if r is not None and r.verdict == 'confirmed']
        self.assertEqual(len(resolved), 1, "exactly one row may take the answer")
        self.assertEqual(resolved[0].status_type, 'AUTO_TRIAGE',
                         "an auto-triage answer must never be recorded as a verdict on the human decision")

    def test_superseded_result_is_never_rendered_as_an_assessment(self):
        from services.ai_review_service import describe_ai_assessment, VERDICT_SUPERSEDED, VERDICT_SCOPE_DISABLED
        for status_type in ('AUTO_TRIAGE', 'false_p', 'risk_accepted'):
            for verdict in (VERDICT_SUPERSEDED, VERDICT_SCOPE_DISABLED):
                self.assertIsNone(describe_ai_assessment(status_type, verdict))

    # =====================================================================
    # Reversal only touches the decision that was reviewed
    # =====================================================================

    def _fp_bundle(self, finding_id, name):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        fp = NativeFalsePositive(name=name, justification='because')
        self.db.session.add(fp); self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=finding_id))
        self.db.session.commit()
        return fp

    def _ra_bundle(self, finding_id, name, status='pending'):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name=name, status=status)
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding_id))
        self.db.session.commit()
        return ra

    def test_reversal_leaves_a_bundle_created_after_the_review_started(self):
        from services.ai_review_service import _handle_verdict, _snapshot_decision
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        h = self._hierarchy()
        f = self._finding(h['test'].id, false_p=True, active=False)
        reviewed = self._fp_bundle(f.id, 'Reviewed bundle')
        snapshot = _snapshot_decision(f.id, 'false_p')

        # A second, later decision links the same finding while the model runs.
        later = self._fp_bundle(f.id, 'Later bundle')

        _handle_verdict(self.app, self.app.config['DOJO_SERVICE'], f.id, f, 'false_p',
                        'flagged', 'exploitable', 'u@t.com', 'U', 'Prod A', False,
                        reviewed_decision=snapshot)

        self.assertIsNone(self.db.session.get(NativeFalsePositive, reviewed.id))
        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, later.id),
                             "a decision made after the question was asked is not this review's to delete")
        self.assertEqual(
            self.db.session.query(NativeFalsePositiveFinding)
            .filter_by(finding_id=f.id, false_positive_id=later.id).count(), 1)

    def test_reversal_does_not_delete_a_risk_acceptance_with_decision_history(self):
        from services.ai_review_service import _handle_verdict, _snapshot_decision
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        ra = self._ra_bundle(f.id, 'Approved bundle', status='approved')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        _handle_verdict(self.app, self.app.config['DOJO_SERVICE'], f.id, f, 'risk_accepted',
                        'flagged', 'not acceptable', 'u@t.com', 'U', 'Prod A', False,
                        reviewed_decision=snapshot)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertEqual(
            self.db.session.query(NativeRiskAcceptanceFinding)
            .filter_by(finding_id=f.id, risk_acceptance_id=ra.id).count(), 0,
            "the finding is unlinked from the bundle it was accepted under")
        self.assertIsNotNone(self.db.session.get(NativeRiskAcceptance, ra.id),
                             "an approved acceptance is a record of who decided what and must survive")

    def test_reversal_still_cleans_up_an_emptied_undecided_bundle(self):
        from services.ai_review_service import _handle_verdict, _snapshot_decision
        from models.native import NativeRiskAcceptance
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        ra = self._ra_bundle(f.id, 'Pending bundle', status='pending')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        _handle_verdict(self.app, self.app.config['DOJO_SERVICE'], f.id, f, 'risk_accepted',
                        'flagged', 'not acceptable', 'u@t.com', 'U', 'Prod A', False,
                        reviewed_decision=snapshot)

        self.assertIsNone(self.db.session.get(NativeRiskAcceptance, ra.id))

    def test_bundle_shared_with_other_findings_is_kept(self):
        from services.ai_review_service import _handle_verdict, _snapshot_decision
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        h = self._hierarchy()
        f = self._finding(h['test'].id, false_p=True, active=False)
        other = self._finding(h['test'].id, title='Other', false_p=True, active=False)
        fp = self._fp_bundle(f.id, 'Shared bundle')
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=other.id))
        self.db.session.commit()
        snapshot = _snapshot_decision(f.id, 'false_p')

        _handle_verdict(self.app, self.app.config['DOJO_SERVICE'], f.id, f, 'false_p',
                        'flagged', 'exploitable', 'u@t.com', 'U', 'Prod A', False,
                        reviewed_decision=snapshot)

        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, fp.id))
        self.assertEqual(
            self.db.session.query(NativeFalsePositiveFinding)
            .filter_by(false_positive_id=fp.id, finding_id=other.id).count(), 1,
            "the other finding's acceptance of the same bundle is untouched")

    def test_no_revert_when_the_human_already_withdrew_the_decision(self):
        from services.ai_review_service import _handle_verdict, _snapshot_decision
        h = self._hierarchy()
        f = self._finding(h['test'].id, false_p=True, active=False)
        snapshot = _snapshot_decision(f.id, 'false_p')

        # Analyst withdraws the false positive while the review is in flight.
        f.false_p = False
        f.active = True
        self.db.session.commit()

        reverted, _ = _handle_verdict(
            self.app, self.app.config['DOJO_SERVICE'], f.id, f, 'false_p',
            'flagged', 'exploitable', 'u@t.com', 'U', 'Prod A', False,
            reviewed_decision=snapshot)

        self.assertFalse(reverted)

    def test_no_revert_when_the_decision_was_replaced_mid_review(self):
        from services.ai_review_service import _handle_verdict, _snapshot_decision
        from models.native import NativeRiskAcceptance
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        old_ra = self._ra_bundle(f.id, 'Old terms')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        # The old acceptance is withdrawn and a new one takes its place.
        from models.native import NativeRiskAcceptanceFinding
        self.db.session.query(NativeRiskAcceptanceFinding).filter_by(
            risk_acceptance_id=old_ra.id, finding_id=f.id).delete()
        self.db.session.commit()
        new_ra = self._ra_bundle(f.id, 'Renegotiated terms', status='approved')

        reverted, _ = _handle_verdict(
            self.app, self.app.config['DOJO_SERVICE'], f.id, f, 'risk_accepted',
            'flagged', 'not acceptable', 'u@t.com', 'U', 'Prod A', False,
            reviewed_decision=snapshot)

        self.db.session.refresh(f)
        self.assertFalse(reverted)
        self.assertTrue(f.risk_accepted, "the newer acceptance stands")
        self.assertIsNotNone(self.db.session.get(NativeRiskAcceptance, new_ra.id))

    # =====================================================================
    # Rework R1 — a reversal may not reopen what another decision holds closed
    # =====================================================================

    def test_a_newer_acceptance_survives_an_older_reviews_reversal(self):
        """R1: the flags were flipped through toggle_finding_status() BEFORE
        the unlink, in its own commit — and ('active', True) there also clears
        `mitigated` and `false_p`. So a finding covered by an acceptance
        approved while the model was running was reopened anyway."""
        from services.ai_review_service import (_snapshot_decision,
                                                _reviewed_decision_still_stands,
                                                _revert_reviewed_decision)
        from models.native import NativeRiskAcceptance
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        reviewed = self._ra_bundle(f.id, 'Reviewed', status='approved')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        newer = self._ra_bundle(f.id, 'Approved while the model ran', status='approved')
        if _reviewed_decision_still_stands(f.id, 'risk_accepted', snapshot):
            _revert_reviewed_decision(self.app.config['DOJO_SERVICE'], f.id,
                                      'risk_accepted', snapshot)

        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, newer.id).status, 'approved')
        self.assertTrue(f.risk_accepted, "a newer approved acceptance still covers this finding")
        self.assertFalse(f.active)
        self.assertIsNotNone(self.db.session.get(NativeRiskAcceptance, reviewed.id))

    def test_a_reversal_does_not_clear_an_unrelated_mitigation(self):
        """toggle_finding_status('active', True) also wiped `mitigated` and
        `false_p` — decisions this review was never asked about."""
        from services.ai_review_service import _snapshot_decision, _revert_reviewed_decision
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        self._ra_bundle(f.id, 'Reviewed', status='approved')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')
        f.mitigated = datetime(2026, 3, 1)
        self.db.session.commit()

        reopened = _revert_reviewed_decision(self.app.config['DOJO_SERVICE'], f.id,
                                             'risk_accepted', snapshot)

        self.db.session.expire_all()
        self.assertFalse(reopened)
        self.assertIsNotNone(f.mitigated, "the mitigation is somebody else's decision")
        self.assertFalse(f.active)
        self.assertFalse(f.risk_accepted, "but no acceptance covers it any more")

    def test_a_reversal_of_a_false_positive_leaves_an_acceptance_alone(self):
        from services.ai_review_service import _snapshot_decision, _revert_reviewed_decision
        h = self._hierarchy()
        f = self._finding(h['test'].id, false_p=True, risk_accepted=True, active=False)
        self._fp_bundle(f.id, 'Reviewed FP')
        self._ra_bundle(f.id, 'Unrelated acceptance', status='approved')
        snapshot = _snapshot_decision(f.id, 'false_p')

        reopened = _revert_reviewed_decision(self.app.config['DOJO_SERVICE'], f.id,
                                             'false_p', snapshot)

        self.db.session.expire_all()
        self.assertFalse(reopened)
        self.assertFalse(f.false_p, "the reviewed false positive is undone")
        self.assertTrue(f.risk_accepted, "the acceptance was never reviewed and still stands")
        self.assertFalse(f.active)

    def test_a_failed_reversal_leaves_no_partial_state(self):
        from unittest.mock import patch as _patch
        from services.ai_review_service import _snapshot_decision, _revert_reviewed_decision
        from models.native import NativeRiskAcceptanceFinding
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        ra = self._ra_bundle(f.id, 'Reviewed', status='approved')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        with _patch('services.ai_review_service._remaining_acceptance',
                    side_effect=RuntimeError('boom')):
            reopened = _revert_reviewed_decision(self.app.config['DOJO_SERVICE'], f.id,
                                                 'risk_accepted', snapshot)

        self.db.session.expire_all()
        self.assertFalse(reopened)
        self.assertTrue(f.risk_accepted, "a failed reversal must not half-reopen the finding")
        self.assertFalse(f.active)
        self.assertEqual(
            self.db.session.query(NativeRiskAcceptanceFinding)
            .filter_by(risk_acceptance_id=ra.id, finding_id=f.id).count(), 1)

    # =====================================================================
    # Rework R2 — the decision, not the bundle, is the identity
    # =====================================================================

    def _revised_bundle(self, finding_id, proof='justified'):
        """An approved acceptance carrying revision history.

        Built from the model rather than driven through the approval service:
        the authorization path is lifecycle-03's subject and is covered by its
        own tests. What matters here is only that the bundle has an effective
        revision that a later approval can move.
        """
        from models.native import (NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                                   NativeRiskAcceptanceRevision)
        ra = NativeRiskAcceptance(name='Bundle', status='approved', proof=proof,
                                  expiration_date=date.today() + timedelta(days=30))
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id,
                                                        finding_id=finding_id))
        rev = NativeRiskAcceptanceRevision(risk_acceptance_id=ra.id, revision_no=1,
                                           status='approved', name=ra.name, proof=proof)
        rev.set_finding_ids([finding_id])
        self.db.session.add(rev)
        self.db.session.commit()
        return ra, rev

    def _approve_next_revision(self, ra, finding_id, proof, status='approved'):
        """Append a revision; 'approved' supersedes the one in force."""
        from models.native import NativeRiskAcceptanceRevision
        prior = sorted(ra.revisions, key=lambda r: r.revision_no)[-1]
        rev = NativeRiskAcceptanceRevision(
            risk_acceptance_id=ra.id, revision_no=prior.revision_no + 1,
            status=status, name=ra.name, proof=proof)
        rev.set_finding_ids([finding_id])
        self.db.session.add(rev)
        if status == 'approved':
            prior.status = 'superseded'
            ra.proof = proof
        self.db.session.commit()
        return rev

    def test_a_new_revision_of_the_same_bundle_supersedes_the_old_review(self):
        """R2: the snapshot was a list of bundle ids, and a bundle id does not
        change when its terms do. An answer about revision 1 still counted as an
        answer about revision 2."""
        from services.ai_review_service import (_snapshot_decision,
                                                _reviewed_decision_still_stands)
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        ra, _rev1 = self._revised_bundle(f.id)
        snapshot = _snapshot_decision(f.id, 'risk_accepted')
        self.assertTrue(_reviewed_decision_still_stands(f.id, 'risk_accepted', snapshot))

        self._approve_next_revision(ra, f.id, 'renegotiated justification')

        self.assertFalse(_reviewed_decision_still_stands(f.id, 'risk_accepted', snapshot),
                         "the bundle id is the same, but the decision is not")

    def test_a_pending_revision_does_not_supersede_the_decision_in_force(self):
        """Only an APPROVED change moves the decision. A proposal awaiting
        approval leaves the reviewed terms in force, so the review still
        applies to them."""
        from services.ai_review_service import (_snapshot_decision,
                                                _reviewed_decision_still_stands)
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        ra, _rev1 = self._revised_bundle(f.id)
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        self._approve_next_revision(ra, f.id, 'proposed, not yet approved', status='pending')

        self.assertTrue(_reviewed_decision_still_stands(f.id, 'risk_accepted', snapshot))

    def test_a_stale_decision_ref_supersedes_the_review(self):
        """The reference recorded at dispatch is now read back and checked. It
        was written by lifecycle-03 and never consulted."""
        from services.ai_review_service import (_snapshot_decision,
                                                _reviewed_decision_still_stands)
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        ra, first_rev = self._revised_bundle(f.id)
        self._approve_next_revision(ra, f.id, 'renegotiated')

        # A snapshot taken now agrees with the current revision, but the review
        # was dispatched for the FIRST one.
        snapshot = _snapshot_decision(f.id, 'risk_accepted',
                                      decision_ref=f'ra_revision:{first_rev.id}')
        self.assertFalse(_reviewed_decision_still_stands(f.id, 'risk_accepted', snapshot))

    def test_the_current_decision_ref_still_applies(self):
        from services.ai_review_service import (_snapshot_decision,
                                                _reviewed_decision_still_stands)
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        ra, _rev1 = self._revised_bundle(f.id)
        current = sorted(ra.revisions, key=lambda r: r.revision_no)[-1]

        snapshot = _snapshot_decision(f.id, 'risk_accepted',
                                      decision_ref=f'ra_revision:{current.id}')
        self.assertTrue(_reviewed_decision_still_stands(f.id, 'risk_accepted', snapshot))

    def test_the_worker_reads_the_decision_ref_off_its_own_row(self):
        from models.dashboard import AIReview
        from services.ai_review_service import _review_decision_ref
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        row = AIReview(finding_id=f.id, status_type='risk_accepted', user_email='u@t.com',
                       user_name='U', verdict='pending', reasoning='...', reverted=False,
                       decision_ref='ra_revision:42')
        self.db.session.add(row); self.db.session.commit()

        self.assertEqual(_review_decision_ref(row.id), 'ra_revision:42')
        self.assertIsNone(_review_decision_ref(None))

    # =====================================================================
    # Tur 3 R1 — only the reviewed decision's own flag is recomputed
    # =====================================================================

    def test_ra_reversal_preserves_an_unbundled_false_positive(self):
        """Tur 3 R1: both flags were re-derived from junction rows, so a false
        positive set by the plain status toggle — which creates no bundle at
        all — was read as "no decision" and silently cleared. Absence of a
        bundle is absence of evidence, not evidence of absence."""
        from services.ai_review_service import _snapshot_decision, _revert_reviewed_decision
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, false_p=True, active=False)
        self._ra_bundle(f.id, 'Reviewed', status='approved')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        reopened = _revert_reviewed_decision(self.app.config['DOJO_SERVICE'], f.id,
                                             'risk_accepted', snapshot)

        self.db.session.expire_all()
        self.assertFalse(reopened)
        self.assertFalse(f.risk_accepted, "the reviewed acceptance is undone")
        self.assertTrue(f.false_p, "the unbundled false positive was never reviewed")
        self.assertFalse(f.active)

    def test_fp_reversal_preserves_an_unbundled_risk_acceptance(self):
        from services.ai_review_service import _snapshot_decision, _revert_reviewed_decision
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, false_p=True, active=False)
        self._fp_bundle(f.id, 'Reviewed FP')
        snapshot = _snapshot_decision(f.id, 'false_p')

        reopened = _revert_reviewed_decision(self.app.config['DOJO_SERVICE'], f.id,
                                             'false_p', snapshot)

        self.db.session.expire_all()
        self.assertFalse(reopened)
        self.assertFalse(f.false_p)
        self.assertTrue(f.risk_accepted, "the unbundled acceptance was never reviewed")
        self.assertFalse(f.active)

    def test_reversal_of_the_last_decision_still_reopens(self):
        """The guard must not make reversal a no-op: with nothing else holding
        the finding closed, undoing the reviewed decision reopens it."""
        from services.ai_review_service import _snapshot_decision, _revert_reviewed_decision
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)
        self._ra_bundle(f.id, 'Reviewed', status='approved')
        snapshot = _snapshot_decision(f.id, 'risk_accepted')

        reopened = _revert_reviewed_decision(self.app.config['DOJO_SERVICE'], f.id,
                                             'risk_accepted', snapshot)

        self.db.session.expire_all()
        self.assertTrue(reopened)
        self.assertTrue(f.active)
        self.assertFalse(f.risk_accepted)

    # =====================================================================
    # Tur 3 R2 — the dispatch fixes the identity; the worker never re-finds it
    # =====================================================================

    def test_a_delayed_worker_keeps_its_own_dispatch_identity(self):
        """Tur 3 R2: the worker looked up "the newest pending row for this
        finding" and then read the decision_ref off whatever it found. Dispatch
        A, then dispatch B, and A's thread woke up owning B's row and B's ref —
        reading the ref did not close the hole, it handed the old worker the new
        decision's identity."""
        import services.ai_review_service as ai
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)

        targets, observed = [], []

        def _capture(finding_id, status_type, decision_ref=None):
            observed.append(decision_ref)
            raise RuntimeError('stop before any outbound work')

        with patch.object(ai.threading, 'Thread') as thread:
            thread.side_effect = lambda **kw: MagicMock(start=lambda: targets.append(kw['target']))
            ai.trigger_ai_review(self.app, f.id, 'risk_accepted', 'first@t.com', 'First',
                                 '', decision_ref='ra_revision:11')
            ai.trigger_ai_review(self.app, f.id, 'risk_accepted', 'second@t.com', 'Second',
                                 '', decision_ref='ra_revision:22')

        with patch.object(ai, '_snapshot_decision', side_effect=_capture):
            targets[1]()

        self.assertEqual(observed, ['ra_revision:22'],
                         "the surviving worker must carry the decision it was dispatched for")

    def test_a_worker_whose_row_was_replaced_does_no_outbound_work(self):
        """The second dispatch deletes the first's pending row. The first worker
        owns a row that no longer exists, so it stops before the model call
        rather than adopting the replacement."""
        import services.ai_review_service as ai
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)

        targets = []
        with patch.object(ai.threading, 'Thread') as thread:
            thread.side_effect = lambda **kw: MagicMock(start=lambda: targets.append(kw['target']))
            ai.trigger_ai_review(self.app, f.id, 'risk_accepted', 'first@t.com', 'First',
                                 '', decision_ref='ra_revision:11')
            ai.trigger_ai_review(self.app, f.id, 'risk_accepted', 'second@t.com', 'Second',
                                 '', decision_ref='ra_revision:22')

        with patch('services.ai_review_service.requests.post') as post, \
             patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content') as fetch:
            targets[0]()

        post.assert_not_called()
        fetch.assert_not_called()

    def test_the_surviving_dispatch_still_runs(self):
        """The guard must not stop the review that is actually current."""
        import services.ai_review_service as ai
        h = self._hierarchy()
        f = self._finding(h['test'].id, risk_accepted=True, active=False)

        targets = []
        with patch.object(ai.threading, 'Thread') as thread:
            thread.side_effect = lambda **kw: MagicMock(start=lambda: targets.append(kw['target']))
            ai.trigger_ai_review(self.app, f.id, 'risk_accepted', 'only@t.com', 'Only',
                                 '', decision_ref='ra_revision:11')

        with patch('services.ai_review_service.requests.post',
                   return_value=_llm_response('confirmed', flow='false_p')) as post:
            targets[0]()

        self.assertTrue(post.called, "the current dispatch's own work must go ahead")

    def test_the_batch_dispatcher_hands_each_worker_its_own_row(self):
        from services.ai_review_service import _perform_batch_review
        from models.dashboard import AIReview
        h = self._hierarchy()
        f = self._finding(h['test'].id)

        seen = {}

        def _fake(app, f_id, product_name, review_id=None, **kwargs):
            seen[f_id] = review_id
            return 'success'

        with patch('services.ai_review_service._review_one_batch_finding', side_effect=_fake):
            _perform_batch_review(self.app, [{'id': f.id}], 'Prod A')

        row = self.db.session.query(AIReview).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(seen[f.id], row.id,
                         "the worker is given the row created for it, not left to find one")

    # =====================================================================
    # Existing guardrails must survive
    # =====================================================================

    def test_truncated_response_reverts_nothing(self):
        from services.ai_review_service import _perform_review
        h = self._hierarchy()
        f = self._finding(h['test'].id, false_p=True, active=False)
        fp = self._fp_bundle(f.id, 'Analyst bundle')
        self._pending(f.id, 'false_p')

        truncated = MagicMock()
        truncated.status_code = 200
        truncated.json.return_value = {'choices': [{
            'message': {'content': '{"verdict": "flagged", "reasoning": "partial'},
            'finish_reason': 'length',
        }]}

        with patch('services.ai_review_service.requests.post', return_value=truncated):
            _perform_review(self.app, f.id, 'false_p', 'u@t.com', 'U', '', False)

        self.db.session.refresh(f)
        self.assertTrue(f.false_p, "a truncated answer may not overturn a human decision")
        from models.native import NativeFalsePositive
        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, fp.id))

    def test_sec_admin_override_is_preserved(self):
        from services.ai_review_service import _perform_review
        h = self._hierarchy()
        f = self._finding(h['test'].id, false_p=True, active=False)
        self._pending(f.id, 'false_p')

        with patch('services.ai_review_service.requests.post',
                   return_value=_llm_response('flagged', flow='false_p')):
            _perform_review(self.app, f.id, 'false_p', 'sec@t.com', 'Sec', '', True)

        self.db.session.refresh(f)
        self.assertTrue(f.false_p)

    def test_auto_fp_refuses_a_finding_a_human_already_decided(self):
        """A human decision made while the auto-triage review ran wins."""
        from services.ai_review_service import get_auto_fp_gate_status
        from models.dashboard import AIReview
        h = self._hierarchy()
        f = self._finding(h['test'].id, active=False, risk_accepted=True)
        review = AIReview(finding_id=f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          verdict='flagged', assessment='false_positive', reasoning='mismatch',
                          parse_mode='strict_json', machine_verified=True,
                          evidence_quality='authoritative', reason_code='advisory_package_mismatch',
                          confidence=0.99, missing_evidence_json='[]')
        self.db.session.add(review); self.db.session.commit()
        self.settings.set('AI_FP_AUTO_APPLY_ENABLED', '1')

        gate = get_auto_fp_gate_status(review, f, self.settings)
        self.assertFalse(gate['eligible'])
        self.assertIn('no longer active', gate['reason'])


if __name__ == '__main__':
    unittest.main()
