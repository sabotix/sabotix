"""Lifecycle 15 — no-fix fair queue, evidence freshness and re-evaluation.

Covers the mandatory scenarios from internal plan LIFECYCLE-15:
  * an eligible finding behind a full page of ineligible ones is eventually
    reached (catch-up starvation is gone);
  * closed/ineligible tracking is re-evaluated after a reopen / silent change;
  * a long registry outage escalates stale evidence to a person instead of
    leaving the acceptance silently valid forever; disabled mode still rechecks
    active acceptances; a two-worker stale claim is recovered;
  * registry-route requeue includes ACTIVE acceptances, is bounded, and skips
    disabled routes.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone, timedelta
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.dashboard import SystemSetting, User
from models.native import (
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativePackageRegistry,
    NativePackageRegistryRoute,
    NativeProduct,
    NativeProject,
    NativeReviewCase,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services.findings_service import FindingsService
from services.registry_clients import RegistryCheckResult
from tests import pg_support


class Lifecycle15NoFixFairQueueTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):

        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""

        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

        from models import db as _db
        cls.db = _db

        pt = NativeProduct(name="Type L15")
        cls.db.session.add(pt); cls.db.session.flush()
        prod = NativeProject(name="Prod L15", prod_type_id=pt.id)
        cls.db.session.add(prod); cls.db.session.flush()
        cls.project = prod
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env); cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan L15")
        cls.db.session.add(tool); cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test); cls.db.session.flush()

        cls.admin_user = User(id="admin_l15", name="Admin L15", email="admin-l15@test.com")
        cls.admin_user.role = "admin"
        cls.db.session.add(cls.admin_user)
        cls.db.session.commit()

        cls.dojo_service = FindingsService(cls.db.session)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()
    def setUp(self):
        # The registry answering "nothing newer published" for every package,
        # and the publication probe confirming any named patch version. These
        # tests are about queueing, not evidence classification (see task 14).
        check_patcher = patch(
            'services.no_fix_auto_ra_service._check_registry',
            return_value=RegistryCheckResult(ok=True, latest_version=None))
        check_patcher.start()
        self.addCleanup(check_patcher.stop)
        probe_patcher = patch(
            'services.no_fix_auto_ra_service._publication_checker',
            return_value=lambda version: True)
        probe_patcher.start()
        self.addCleanup(probe_patcher.stop)
        advisory_patcher = patch(
            'services.advisory_evidence_service.collect_advisory_evidence',
            side_effect=self._advisory_for)
        advisory_patcher.start()
        self.addCleanup(advisory_patcher.stop)

    @staticmethod
    def _advisory_for(cve, ecosystem, package_name, *args, **kwargs):
        """A covering advisory for WHATEVER package is asked about, naming no
        patched version — the confirmed no-fix case these tests assume."""
        github_ecosystem = {'pypi': 'pip', 'npm': 'npm', 'maven': 'maven', 'nuget': 'nuget'}
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-l15'], 'advisory_urls': [],
            'affected_packages': [{
                'ecosystem': github_ecosystem.get(ecosystem, ecosystem),
                'name': package_name,
                'vulnerable_version_range': '>= 0', 'first_patched_version': None,
            }],
            'machine_verified_package_mismatch': False,
            'fetched_at': datetime.now(timezone.utc).isoformat(),
        }

    def tearDown(self):
        self.db.session.rollback()
        from models.dashboard import AuditLog, FindingClassification
        from models.native import NativeFindingObservation, NativeTestImport, NativeNote
        # The reimport-integration tests below run a real import, which writes
        # observation and import rows that reference the findings deleted at the
        # end of this method. Left behind they outlive their finding and the
        # next test's writes land next to orphans.
        self.db.session.query(NativeFindingObservation).delete()
        self.db.session.query(NativeNote).delete()
        self.db.session.query(NativeTestImport).delete()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativePackageRegistryRoute).delete()
        self.db.session.query(NativePackageRegistry).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('NO_FIX_%')).delete(synchronize_session=False)
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeReviewCase).delete()
        self.db.session.query(FindingClassification).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.commit()
        # Bulk deletes do not reliably detach every expired relationship row.
        # Reused SQLite primary keys otherwise collide with stale identity-map
        # objects under long-suite GC/order. Retain only the shared fixture roots.
        self.db.session.expunge_all()
        self.db.session.add(self.test)
        self.db.session.add(self.admin_user)
        self.db.session.add(self.project)

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    def _create_finding(self, **kwargs):
        defaults = {
            'test_id': self.test.id,
            'title': 'Vulnerability in test-pkg',
            'severity': 'High',
            'active': True,
            'component_name': 'test-pkg',
            'component_version': '1.0.0',
            'tags': ['sca'],
            'mitigation': '',
            'risk_level': 'high',
            'cve': 'CVE-2026-0001',
            'date': date.today(),
        }
        defaults.update(kwargs)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _set_queue_settings(self, **values):
        """Force the queue-policy resolver to answer specific keys."""
        import services.no_fix_auto_ra_service as svc
        real = svc._no_fix_queue_setting
        p = patch(
            'services.no_fix_auto_ra_service._no_fix_queue_setting',
            side_effect=lambda key, default=None: (
                values[key] if key in values else real(key, default)))
        p.start()
        self.addCleanup(p.stop)
        return p

    # -----------------------------------------------------------------
    # 1. Catch-up starvation
    # -----------------------------------------------------------------

    def test_an_eligible_finding_behind_a_full_page_of_ineligible_ones_is_reached(self):
        """First N ineligible findings are RECORDED (not skipped), so the
        id-ordered catch-up window advances and the eligible finding behind
        them is finally tracked and checked — the 1000-row starvation is gone."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        self._set_queue_settings(NO_FIX_CATCHUP_PAGE_SIZE=2)

        # Two ineligible (non-SCA) findings with lower ids, then an eligible one.
        first_noisy = self._create_finding(title='ZAP 1', tags=['sast'], component_name=None, component_version=None)
        second_noisy = self._create_finding(title='ZAP 2', tags=['sast'], component_name=None, component_version=None)
        eligible = self._create_finding(title='SCA lib', component_name='requests',
                                        component_version='2.25.0', file_path='requirements.txt')
        self.assertTrue(eligible.id > second_noisy.id)

        run_no_fix_daily_job(self.app)

        tracked = {r.finding_id: r for r in self.db.session.query(NativeNoFixAutoRA).all()}
        # Page 1: the two ineligible findings are recorded WITH their reason...
        self.assertIn(first_noisy.id, tracked)
        self.assertEqual(tracked[first_noisy.id].status, 'ineligible')
        self.assertTrue(tracked[first_noisy.id].skip_reason)
        self.assertIn(second_noisy.id, tracked)
        self.assertEqual(tracked[second_noisy.id].status, 'ineligible')
        # ...and the page bound meant the eligible finding was not yet reached.
        self.assertNotIn(eligible.id, tracked)

        # Next sweep: the window has advanced past the recorded ineligible rows.
        run_no_fix_daily_job(self.app)
        self.db.session.expire_all()
        tracked = {r.finding_id: r for r in self.db.session.query(NativeNoFixAutoRA).all()}
        self.assertIn(eligible.id, tracked)
        self.assertEqual(tracked[eligible.id].status, 'active')
        self.assertIsNone(tracked[eligible.id].skip_reason)

    def test_ineligible_recording_is_idempotent(self):
        from services.no_fix_auto_ra_service import _track_ineligible_finding
        f = self._create_finding(title='ZAP', tags=['sast'], component_name=None, component_version=None)
        self.assertIsNotNone(_track_ineligible_finding(self.db.session, f, 'not SCA'))
        self.assertIsNone(_track_ineligible_finding(self.db.session, f, 'not SCA again'))
        self.assertEqual(self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).count(), 1)

    # -----------------------------------------------------------------
    # 2. Re-evaluation after change / reopen
    # -----------------------------------------------------------------

    def test_a_reopen_event_revalidates_closed_tracking_and_the_row_is_redecided(self):
        """Closed/ineligible tracking + reopen: the lifecycle event flips the
        settled row back to pending and the next check re-decides it."""
        from services.finding_state_service import record_lifecycle_event
        from services.no_fix_auto_ra_service import _perform_no_fix_check, run_no_fix_daily_job

        f = self._create_finding(mitigation='fixed by hand')
        run_no_fix_daily_job(self.app)
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).one()
        self.assertEqual(row.status, 'ineligible')
        self.assertTrue(row.skip_reason)

        # The human clears the mitigation and the finding is reopened through
        # the task-10 event path — the settled tracking decision must not
        # outlive the facts it was made against.
        f.mitigation = None
        self.db.session.commit()
        record_lifecycle_event(self.db.session, f.id, 'reopened',
                               old_state='mitigated', new_state='active', reason='reopened by hand')
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'pending')
        self.assertIsNone(row.skip_reason)
        self.assertIsNone(row.next_check_at)  # due immediately

        # Revalidation is idempotent: a second event does not duplicate or fail.
        record_lifecycle_event(self.db.session, f.id, 'reopened')
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'pending')

        # And the re-decision runs through the normal check path.
        _perform_no_fix_check(self.db.session, row, self.dojo_service)
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'active')
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

    def test_a_silent_data_change_is_caught_by_the_bounded_ineligible_retry(self):
        """No lifecycle event was fired, but the finding's facts changed: the
        bounded ineligible retry re-runs eligibility and the row graduates."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job

        f = self._create_finding(mitigation='patched upstream', file_path='requirements.txt')
        run_no_fix_daily_job(self.app)
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).one()
        self.assertEqual(row.status, 'ineligible')

        # Silent change: mitigation cleared directly, no event recorded.
        f.mitigation = None
        self.db.session.commit()

        # Force the retry cadence to "due now".
        row.next_check_at = None
        self.db.session.commit()

        run_no_fix_daily_job(self.app)
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'active')

    def test_a_still_ineligible_row_is_rescheduled_not_retried_daily(self):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        f = self._create_finding(mitigation='patched upstream', file_path='requirements.txt')
        run_no_fix_daily_job(self.app)
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).one()
        self.assertEqual(row.status, 'ineligible')

        # A run that finds it still ineligible must push it back in time
        # (slow cadence), not select it again on the next sweep.
        self._set_queue_settings(NO_FIX_INELIGIBLE_RETRY_DAYS=7)
        row.next_check_at = None
        self.db.session.commit()
        run_no_fix_daily_job(self.app)
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'ineligible')
        self.assertIsNotNone(row.next_check_at)
        naive_now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.assertTrue(row.next_check_at > naive_now + timedelta(days=6))

    # -----------------------------------------------------------------
    # 3. Registry outage, stale evidence, claim recovery
    # -----------------------------------------------------------------

    def _active_row_with_aged_evidence(self, *, evidence_age_days=20,
                                       failure_streak=2, next_check_in_days=5):
        f = self._create_finding()
        ra = NativeRiskAcceptance(
            name='Auto RA: No Fix Available (test-pkg 1.0.0)', status='approved',
            origin='no_fix_available',
        )
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        f.risk_accepted = True
        f.active = False
        now = datetime.now(timezone.utc)
        row = NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='pypi', package_name='test-pkg',
            installed_version='1.0.0', status='active', risk_acceptance_id=ra.id,
            first_checked_at=now - timedelta(days=30),
            last_checked_at=now - timedelta(days=1),
            last_success_at=now - timedelta(days=evidence_age_days),
            failure_streak=failure_streak,
            next_check_at=now + timedelta(days=next_check_in_days),
            outcome='confirmed_no_fix',
        )
        self.db.session.add(row)
        self.db.session.commit()
        return f, row

    def test_a_long_registry_outage_escalates_stale_evidence_instead_of_silent_validity(self):
        """Registry down past the max evidence age: the acceptance is NOT
        silently valid forever and NOT silently revoked — a person is asked."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        self._set_queue_settings(NO_FIX_EVIDENCE_MAX_AGE_DAYS=7)

        # The outage: every attempt fails.
        outage = patch('services.no_fix_auto_ra_service._check_registry',
                       return_value=RegistryCheckResult(ok=False, latest_version=None,
                                                        error='registry unreachable',
                                                        error_code='network_error'))
        outage.start(); self.addCleanup(outage.stop)

        f, row = self._active_row_with_aged_evidence(evidence_age_days=20, next_check_in_days=5)

        run_no_fix_daily_job(self.app)

        self.db.session.refresh(row)
        self.assertEqual(row.status, 'needs_review')
        self.db.session.refresh(f)
        # The acceptance stays in force — the outage proves nothing about the fix.
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)
        ra = self.db.session.get(NativeRiskAcceptance, row.risk_acceptance_id)
        self.assertEqual(ra.status, 'approved')
        # ...and a person has it, exactly once.
        cases = self.db.session.query(NativeReviewCase).filter_by(finding_id=f.id).all()
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].case_type, 'no_fix_stale_evidence')
        self.assertEqual(cases[0].source_ref, f'no_fix_stale:{row.id}')

        # Idempotent: another sweep during the same outage opens no second case.
        run_no_fix_daily_job(self.app)
        self.assertEqual(
            self.db.session.query(NativeReviewCase).filter_by(finding_id=f.id).count(), 1)

    def test_fresh_evidence_is_not_escalated_during_an_outage(self):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        self._set_queue_settings(NO_FIX_EVIDENCE_MAX_AGE_DAYS=30)
        outage = patch('services.no_fix_auto_ra_service._check_registry',
                       return_value=RegistryCheckResult(ok=False, latest_version=None,
                                                        error='registry unreachable',
                                                        error_code='network_error'))
        outage.start(); self.addCleanup(outage.stop)
        f, row = self._active_row_with_aged_evidence(evidence_age_days=3, failure_streak=1)
        run_no_fix_daily_job(self.app)
        self.db.session.refresh(row)
        self.assertNotEqual(row.status, 'needs_review')
        self.assertIsNone(self.db.session.query(NativeReviewCase).filter_by(finding_id=f.id).first())

    def test_disabled_mode_still_rechecks_active_acceptances(self):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        f, row = self._active_row_with_aged_evidence(evidence_age_days=2, next_check_in_days=0)
        row.next_check_at = (
            datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1))
        self.db.session.commit()

        run_no_fix_daily_job(self.app, allow_new_acceptances=False)

        self.db.session.refresh(row)
        # Attempted (evidence refreshed), not accepted anew, nothing revoked.
        self.assertEqual(row.status, 'active')
        naive_now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.assertTrue(row.last_success_at > naive_now - timedelta(minutes=30))

    def test_an_interrupted_check_claim_is_recovered_and_processed(self):
        """Two-worker safety: a row wedged in 'checking' by a dead worker is
        recovered by the sweep and actually checked."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        f = self._create_finding()
        wedged = NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='pypi', package_name='test-pkg',
            installed_version='1.0.0', status='checking',
            first_checked_at=datetime.now(timezone.utc) - timedelta(hours=3),
            last_checked_at=datetime.now(timezone.utc) - timedelta(hours=3),
        )
        self.db.session.add(wedged)
        self.db.session.commit()

        run_no_fix_daily_job(self.app)

        self.db.session.refresh(wedged)
        self.assertEqual(wedged.status, 'active')
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

    # -----------------------------------------------------------------
    # 4. Registry-route requeue
    # -----------------------------------------------------------------

    def _make_route(self, pattern='test-pkg', enabled=True, project_id=None):
        registry = NativePackageRegistry(
            name='Private PyPI L15', ecosystem='pypi', protocol='pypi_json',
            base_url='https://pypi.internal.example/simple')
        self.db.session.add(registry); self.db.session.flush()
        route = NativePackageRegistryRoute(
            name='route-l15', registry_id=registry.id, ecosystem='pypi',
            match_type='exact', pattern=pattern, enabled=enabled, project_id=project_id)
        self.db.session.add(route)
        self.db.session.commit()
        return route

    def test_route_requeue_includes_active_acceptances_and_is_bounded(self):
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        route = self._make_route()

        active_f, active_row = self._active_row_with_aged_evidence(
            evidence_age_days=1, failure_streak=0, next_check_in_days=3)
        other_f = self._create_finding(title='same package, failed earlier', component_name='test-pkg')
        other_row = NativeNoFixAutoRA(
            finding_id=other_f.id, ecosystem='pypi', package_name='test-pkg',
            installed_version='2.0.0', status='check_failed',
            last_check_error='boom', last_checked_at=datetime.now(timezone.utc) - timedelta(hours=2))
        self.db.session.add(other_row)
        self.db.session.commit()

        # Bound of 1: only one row is touched — a route change cannot become
        # an unbounded mutation.
        matched = requeue_rows_for_registry_route(self.db.session, route, limit=1)
        self.assertEqual(matched, 1)

        matched = requeue_rows_for_registry_route(self.db.session, route)
        self.assertEqual(matched, 2)

        self.db.session.refresh(active_row)
        # The ACTIVE acceptance stays linked and in force, but is re-decided:
        # it is due immediately with the new route.
        self.assertEqual(active_row.status, 'active')
        self.assertIsNotNone(active_row.risk_acceptance_id)
        self.assertIsNone(active_row.next_check_at)
        self.db.session.refresh(other_row)
        self.assertEqual(other_row.status, 'pending')
        self.assertIsNone(other_row.last_check_error)

        # Unmatched packages are untouched by an exact route.
        stray_f = self._create_finding(title='stray', component_name='unrelated')
        stray_row = NativeNoFixAutoRA(
            finding_id=stray_f.id, ecosystem='pypi', package_name='unrelated',
            installed_version='1.0.0', status='check_failed',
            last_checked_at=datetime.now(timezone.utc))
        self.db.session.add(stray_row)
        self.db.session.commit()
        requeue_rows_for_registry_route(self.db.session, route)
        self.db.session.refresh(stray_row)
        self.assertEqual(stray_row.status, 'check_failed')

    def test_a_disabled_route_refuses_requeue(self):
        route = self._make_route(enabled=False)
        f, row = self._active_row_with_aged_evidence(next_check_in_days=3)
        self._login_as(self.admin_user)
        resp = self.client.post(f'/config/package-registry-routes/{route.id}/requeue')
        self.assertEqual(resp.status_code, 302)
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'active')
        self.assertIsNotNone(row.next_check_at)

    def test_summary_reports_queue_health(self):
        from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary
        f, row = self._active_row_with_aged_evidence(evidence_age_days=2, next_check_in_days=1)
        summary = get_no_fix_auto_ra_summary(self.db.session)
        qh = summary['queue_health']
        self.assertIsNotNone(qh)
        self.assertIn('due_backlog', qh)
        self.assertIn('stale_evidence_active', qh)
        self.assertIn('untracked_active_findings', qh)
        self.assertGreaterEqual(qh['untracked_active_findings'], 0)

    # -----------------------------------------------------------------
    # 5. Review round 1 rework — R1/R2/R3
    # -----------------------------------------------------------------

    def _tracking(self, finding, **kw):
        defaults = dict(finding_id=finding.id, ecosystem='pypi', package_name='test-pkg',
                        installed_version='1.0.0', status='closed',
                        last_checked_at=datetime.now(timezone.utc))
        defaults.update(kw)
        row = NativeNoFixAutoRA(**defaults)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    # -- R1: the hook does not own the caller's transaction -----------------

    def test_the_lifecycle_hook_does_not_commit(self):
        """Round18 repro. `record_lifecycle_event` documents an in-transaction,
        commit=False contract; the hook ran session.commit(), so anything the
        caller wrote afterwards could no longer be rolled back with it."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f = self._create_finding(title='hook must not commit')
        self._tracking(f)
        with patch.object(self.db.session, 'commit',
                          wraps=self.db.session.commit) as commit:
            revalidate_tracking_for_finding(self.db.session, f.id, 'event not yet committed')
        self.assertEqual(commit.call_count, 0)

    def test_a_failing_audit_write_rolls_the_revalidation_back_too(self):
        """The reason the commit mattered. The whole transition — finding,
        event and tracking row — either lands or it does not."""
        from services.finding_state_service import record_lifecycle_event
        f = self._create_finding(title='all or nothing')
        row = self._tracking(f)
        row_id, before = row.id, row.status

        try:
            record_lifecycle_event(self.db.session, f.id, event_type='reopened',
                                   old_state='mitigated', new_state='active')
            raise RuntimeError('the audit write fails here')
        except RuntimeError:
            self.db.session.rollback()

        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeNoFixAutoRA, row_id).status, before,
                         'the tracking change survived a transaction that was rolled back')

    # -- R2: the re-check uses the identity the finding has NOW -------------

    def test_a_version_change_is_rechecked_against_the_new_version(self):
        """Round18 repro. The row went back to pending still saying 1.0.0, so
        the next check asked the registry about a version nobody reported."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f = self._create_finding(title='version moved')
        row = self._tracking(f)
        f.component_version = '2.0.0'
        self.db.session.commit()

        revalidate_tracking_for_finding(self.db.session, f.id, 'version changed')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.installed_version, '2.0.0')
        self.assertEqual(row.status, 'pending')

    def test_an_identity_change_discards_what_was_established_about_the_old_one(self):
        """A confirmed no-fix for 1.0.0 is not weak evidence about 2.0.0 — it is
        evidence about something else."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f = self._create_finding(title='old evidence')
        row = self._tracking(f, outcome='confirmed_no_fix', outcome_reason='no fix',
                             outcome_evidence='{"x": 1}',
                             last_success_at=datetime.now(timezone.utc),
                             failure_streak=3, registry_profile_id=None)
        f.component_version = '2.0.0'
        self.db.session.commit()

        revalidate_tracking_for_finding(self.db.session, f.id, 'version changed')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertIsNone(row.outcome)
        self.assertIsNone(row.outcome_evidence)
        self.assertIsNone(row.last_success_at)
        self.assertEqual(row.failure_streak, 0)

    def test_an_active_acceptance_is_revalidated_when_its_package_changes(self):
        """Status decides whether a settled DECISION is revisited; identity
        decides whether the evidence still describes the package in front of
        us. The second question applies to an active acceptance too, which the
        status-only guard skipped entirely."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f, row = self._active_row_with_aged_evidence(evidence_age_days=1)
        before = row.identity_version
        f.component_version = '9.9.9'
        self.db.session.commit()

        changed = revalidate_tracking_for_finding(self.db.session, f.id, 'version changed')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertTrue(changed)
        self.assertEqual(row.installed_version, '9.9.9')
        self.assertGreater(row.identity_version, before)
        self.assertEqual(row.status, 'active',
                         'a changed version is not evidence a fix exists')
        self.assertIsNone(row.next_check_at, 'the acceptance was not re-queued')

    def test_a_verdict_about_the_old_version_is_not_applied(self):
        """The fence. The check reads the identity, then spends real time on the
        network; a decision that comes back about 1.0.0 must not land on a row
        that now says 2.0.0."""
        import services.no_fix_auto_ra_service as svc
        f = self._create_finding(title='fenced')
        row = self._tracking(f, status='pending')
        row_id = row.id

        def move_the_version(tracking_row, targets):
            # Simulates the reimport that lands while the registry call is in
            # flight, from its own session, exactly as production would.
            from sqlalchemy.orm import Session as _S
            other = _S(bind=self.db.session.get_bind())
            try:
                other.execute(
                    svc.db.update(NativeNoFixAutoRA)
                    .where(NativeNoFixAutoRA.id == row_id)
                    .values(installed_version='2.0.0',
                            identity_version=NativeNoFixAutoRA.identity_version + 1))
                other.commit()
            finally:
                other.close()
            return RegistryCheckResult(ok=True, latest_version='1.5.0', error=None)

        with patch.object(svc, '_run_registry_check_spec', side_effect=move_the_version):
            svc._perform_no_fix_check(self.db.session, row, MagicMock())

        self.db.session.expire_all()
        fresh = self.db.session.get(NativeNoFixAutoRA, row_id)
        self.assertEqual(fresh.installed_version, '2.0.0')
        self.assertIsNone(fresh.outcome,
                          'a verdict about 1.0.0 was written onto a row that says 2.0.0')
        self.assertEqual(fresh.status, 'pending',
                         'the row was left claimed instead of being returned to the queue')

    # -- R3: the bounded requeue advances -----------------------------------

    def test_an_unrelated_first_page_does_not_hide_a_matching_row(self):
        """Round18 repro. The LIMIT was applied before the route match, so a
        page of rows this route does not own was re-read on every pass and the
        matching row behind it was never reached. A bound without a cursor is a
        permanently truncated sweep."""
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        route = self._make_route(pattern='wanted')
        first = self._create_finding(title='unrelated', component_name='other')
        self._tracking(first, package_name='other', status='check_failed')
        target_f = self._create_finding(title='target', component_name='wanted')
        target = self._tracking(target_f, package_name='wanted', status='check_failed')

        for _ in range(3):
            requeue_rows_for_registry_route(self.db.session, route, limit=1)

        self.db.session.refresh(target)
        self.assertEqual(target.status, 'pending')

    def test_every_matching_row_is_reached_in_a_finite_number_of_passes(self):
        """Multi-page queue, mixed packages. Bounded work per pass, and the
        whole set covered — the two things that were traded against each other."""
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        route = self._make_route(pattern='wanted')
        wanted, untouched = [], []
        for i in range(6):
            f = self._create_finding(title=f'unrelated {i}', component_name='other')
            untouched.append(self._tracking(f, package_name='other', status='check_failed'))
            g = self._create_finding(title=f'target {i}', component_name='wanted')
            wanted.append(self._tracking(g, package_name='wanted', status='check_failed'))

        for _ in range(12):
            requeue_rows_for_registry_route(self.db.session, route, limit=2)

        self.db.session.expire_all()
        for row in wanted:
            self.db.session.refresh(row)
            self.assertEqual(row.status, 'pending', 'a matching row was never reached')
        for row in untouched:
            self.db.session.refresh(row)
            self.assertEqual(row.status, 'check_failed',
                             'a row this route does not own was modified')

    def test_the_project_scope_is_applied_before_the_bound(self):
        """Applied after the LIMIT it reduces a page instead of selecting one,
        so a page full of another project's rows returns nothing and the sweep
        stalls there."""
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        other_project = NativeProject(name='Other Project L15',
                                      prod_type_id=self.project.prod_type_id)
        self.db.session.add(other_project); self.db.session.flush()
        other_env = NativeEnvironment(name='other-env', product_id=other_project.id)
        self.db.session.add(other_env); self.db.session.flush()
        other_test = NativeTest(environment_id=other_env.id, scan_tool_id=self.test.scan_tool_id,
                                title='other', scan_date=date.today())
        self.db.session.add(other_test); self.db.session.commit()

        for i in range(4):
            f = NativeFinding(test_id=other_test.id, title=f'other project {i}',
                              severity='High', active=True, component_name='wanted',
                              component_version='1.0.0', tags=['sca'], date=date.today())
            self.db.session.add(f); self.db.session.flush()
            self._tracking(f, package_name='wanted', status='check_failed')

        mine_f = self._create_finding(title='mine', component_name='wanted')
        mine = self._tracking(mine_f, package_name='wanted', status='check_failed')

        route = self._make_route(pattern='wanted', project_id=self.project.id)
        matched = requeue_rows_for_registry_route(self.db.session, route, limit=2)
        self.db.session.refresh(mine)
        self.assertEqual(matched, 1)
        self.assertEqual(mine.status, 'pending')

    # -----------------------------------------------------------------
    # 6. Review round 2 rework — R2 decision inputs, R4 routing generation
    # -----------------------------------------------------------------

    def test_a_mitigation_change_revalidates_without_touching_the_package(self):
        """Round2 repro. The comparison asked "did the package change?" — an
        analyst editing the mitigation flips eligibility while the package
        triple is byte-identical, and the acceptance stayed due in a week."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f, row = self._active_row_with_aged_evidence(evidence_age_days=1,
                                                     next_check_in_days=7)
        row.outcome = 'confirmed_no_fix'
        row.decision_inputs = 'stale-digest'
        self.db.session.commit()
        before_pkg = (row.ecosystem, row.package_name, row.installed_version)

        f.mitigation = 'Upgrade to patched version 2.0'
        self.db.session.commit()
        changed = revalidate_tracking_for_finding(self.db.session, f.id, 'mitigation changed')
        self.db.session.commit()
        self.db.session.refresh(row)

        self.assertTrue(changed)
        self.assertIsNone(row.next_check_at, 'the acceptance was not made due')
        self.assertIsNone(row.outcome, 'evidence for the old facts survived')
        self.assertEqual((row.ecosystem, row.package_name, row.installed_version), before_pkg,
                         'the package was rewritten by a change that was not about it')

    def test_a_classification_change_revalidates(self):
        """The classification lives in another table, so a comparison of the
        finding's own columns misses it entirely."""
        from models.dashboard import FindingClassification
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f, row = self._active_row_with_aged_evidence(evidence_age_days=1,
                                                     next_check_in_days=7)
        row.outcome = 'confirmed_no_fix'
        self.db.session.commit()
        revalidate_tracking_for_finding(self.db.session, f.id, 'baseline')
        self.db.session.commit()
        from services.no_fix_auto_ra_service import decision_input_fingerprint
        row.decision_inputs = decision_input_fingerprint(self.db.session, f, row)
        row.outcome, row.next_check_at = 'confirmed_no_fix', datetime.now(timezone.utc) + timedelta(days=7)
        self.db.session.commit()

        self.db.session.add(FindingClassification(finding_id=f.id, source_type='package'))
        self.db.session.commit()
        changed = revalidate_tracking_for_finding(self.db.session, f.id, 'reclassified')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertTrue(changed)
        self.assertIsNone(row.outcome)

    def test_an_emptied_version_is_a_change_like_any_other(self):
        """`if version:` skipped an emptied component_version, so a row kept
        checking a version the finding no longer claims."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f = self._create_finding(title='version cleared')
        row = self._tracking(f, installed_version='1.0.0', status='active',
                             outcome='confirmed_no_fix')
        f.component_version = None
        self.db.session.commit()

        revalidate_tracking_for_finding(self.db.session, f.id, 'version cleared')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertNotEqual(row.installed_version, '1.0.0')
        self.assertIsNone(row.outcome)

    def test_an_unresolvable_new_component_blocks_a_decision_on_the_old_name(self):
        """Round2 repro. When the component becomes something we cannot name,
        the old package must not be checked as if it were the current one.
        Uncertainty does not confirm the old identity."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        from services.no_fix_auto_ra_service import decision_input_fingerprint
        f = self._create_finding(title='component replaced')
        ra = NativeRiskAcceptance(name='no-fix RA', status='approved')
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id,
                                                        finding_id=f.id))
        row = self._tracking(f, ecosystem='pypi', package_name='test-pkg',
                             status='active', outcome='confirmed_no_fix',
                             risk_acceptance_id=ra.id,
                             outcome_evidence='{"registry": "pypi"}')
        # The inputs the standing decision was made against.
        row.decision_inputs = decision_input_fingerprint(self.db.session, f, row)
        self.db.session.commit()

        f.component_name = 'some ambiguous (thing)'
        self.db.session.commit()

        revalidate_tracking_for_finding(self.db.session, f.id, 'component changed')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertIsNone(row.outcome, 'evidence about the old package survived')
        self.assertEqual(row.ecosystem, 'unknown')
        self.assertTrue(row.skip_reason)
        self.assertIsNotNone(row.risk_acceptance_id,
                             'the acceptance was revoked on a signal that establishes nothing')

    def test_a_row_that_never_resolved_is_not_treated_as_newly_unknown(self):
        """The resolver is a pure function of the finding: a row that never
        resolved simply still does not resolve. Reading that as "the component
        changed" would block every legacy row forever."""
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        f = self._create_finding(title='never resolved', mitigation='fixed by hand')
        row = self._tracking(f, ecosystem='unknown', package_name='test-pkg',
                             status='ineligible', skip_reason='not eligible')
        f.mitigation = None
        self.db.session.commit()

        revalidate_tracking_for_finding(self.db.session, f.id, 'mitigation cleared')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'pending')
        self.assertIsNone(row.skip_reason)

    @staticmethod
    def _trivy(version):
        import json as _json
        return _json.dumps({
            'SchemaVersion': 2, 'ArtifactName': 'app:v1',
            'Results': [{'Target': 'requirements.txt', 'Vulnerabilities': [{
                'VulnerabilityID': 'CVE-2026-0001', 'PkgName': 'test-pkg',
                'InstalledVersion': version, 'Severity': 'HIGH',
                'Description': 'still vulnerable'}]}],
        }).encode()

    def _import(self, version, build_id, reimport=False):
        import io
        from services.import_service import ImportService
        svc = ImportService(self.db.session)
        call = svc.reimport_scan if reimport else svc.import_scan
        with patch('services.notification_service.NotificationService.schedule_scan_notification'), \
             patch('services.ai_review_service.trigger_batch_ai_review'), \
             patch('services.no_fix_auto_ra_service.trigger_no_fix_check'):
            return call(file_obj=io.BytesIO(self._trivy(version)), filename='trivy.json',
                        product_name='Prod Reimport L15', project_name='dev',
                        environment_name='dev', scan_type='Trivy Scan',
                        branch_tag='main', build_id=build_id)

    def test_a_real_reimport_refreshes_the_tracking_row(self):
        """The integration the round-2 review asked for. `import_service`
        updates an existing finding's component/version/mitigation DIRECTLY —
        no lifecycle event — so the hook on that path never fired for a
        reimport and an acceptance kept resting on a version the import had
        just replaced. Calling the helper by hand does not prove this."""
        from services.no_fix_auto_ra_service import decision_input_fingerprint
        self._import('1.0.0', build_id='100')
        f = (self.db.session.query(NativeFinding)
             .filter(NativeFinding.component_version == '1.0.0',
                     NativeFinding.component_name == 'test-pkg')
             .order_by(NativeFinding.id.desc()).first())
        self.assertIsNotNone(f)
        row = self._tracking(f, installed_version='1.0.0', status='active',
                             outcome='confirmed_no_fix')
        row.decision_inputs = decision_input_fingerprint(self.db.session, f, row)
        row.next_check_at = datetime.now(timezone.utc) + timedelta(days=7)
        self.db.session.commit()

        self._import('3.0.0', build_id='200', reimport=True)

        self.db.session.expire_all()
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).one()
        self.assertEqual(row.installed_version, '3.0.0')
        self.assertIsNone(row.outcome,
                          'the acceptance still rests on evidence this import replaced')
        self.assertIsNone(row.next_check_at, 'the row was not made due')

    def test_a_run_that_cannot_be_placed_does_not_invalidate_the_decision(self):
        """A historical or unplaceable run is evidence about the past. Letting
        it invalidate the current decision would hand a late-arriving older
        pipeline run the power to reopen every settled acceptance."""
        from services.no_fix_auto_ra_service import decision_input_fingerprint
        self._import('1.0.0', build_id='400')
        f = (self.db.session.query(NativeFinding)
             .filter(NativeFinding.component_version == '1.0.0',
                     NativeFinding.component_name == 'test-pkg')
             .order_by(NativeFinding.id.desc()).first())
        row = self._tracking(f, installed_version='1.0.0', status='active',
                             outcome='confirmed_no_fix')
        row.decision_inputs = decision_input_fingerprint(self.db.session, f, row)
        self.db.session.commit()

        # Run 300 of the same day: older than the run already on record.
        self._import('9.9.9', build_id='300', reimport=True)

        self.db.session.expire_all()
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).one()
        self.assertEqual(row.outcome, 'confirmed_no_fix',
                         'a superseded run invalidated the current decision')

    def test_a_route_change_invalidates_evidence_when_the_name_is_unchanged(self):
        """Round2 repro. This ran only when the candidate NAME differed, which
        reads a route change as a rename. A route says which registry is
        authoritative: redirecting `test-pkg` to a different registry leaves the
        name identical and the answer completely different."""
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        route = self._make_route(pattern='test-pkg')
        f = self._create_finding(title='same name, new source')
        row = self._tracking(f, ecosystem='pypi', package_name='test-pkg',
                             status='active', outcome='confirmed_no_fix',
                             outcome_evidence='{"registry": "old"}')
        before = row.identity_version
        self.db.session.commit()

        requeue_rows_for_registry_route(self.db.session, route)
        self.db.session.refresh(row)
        self.assertEqual(row.package_name, 'test-pkg')
        self.assertGreater(row.identity_version, before,
                           'an in-flight check against the old source was left free to write')
        self.assertIsNone(row.outcome)
        self.assertIsNone(row.outcome_evidence)

    def test_a_route_change_fences_a_row_that_is_mid_check(self):
        """The row being checked RIGHT NOW is checked against the source the
        admin just replaced — the one row whose in-flight answer most needs
        fencing, and the one the status filter excluded."""
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        route = self._make_route(pattern='test-pkg')
        f = self._create_finding(title='mid check')
        row = self._tracking(f, ecosystem='pypi', package_name='test-pkg',
                             status='checking', outcome='confirmed_no_fix')
        before = row.identity_version
        self.db.session.commit()

        requeue_rows_for_registry_route(self.db.session, route)
        self.db.session.refresh(row)
        self.assertGreater(row.identity_version, before)
        self.assertEqual(row.status, 'checking',
                         'the claim was stolen from the worker instead of fencing its result')

    def test_the_check_records_the_inputs_its_decision_was_made_against(self):
        """Without this the next revalidation has nothing to compare to, and
        NULL means unknown — which is re-checked, not trusted."""
        from services.no_fix_auto_ra_service import _perform_no_fix_check
        f = self._create_finding(title='records its inputs')
        row = self._tracking(f, ecosystem='pypi', package_name='test-pkg',
                             status='pending')
        _perform_no_fix_check(self.db.session, row, self.dojo_service)
        self.db.session.expire_all()
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).one()
        self.assertTrue(row.decision_inputs)

    # -----------------------------------------------------------------
    # 7. Review round 3 rework — R4 catalog / routing revision
    # -----------------------------------------------------------------

    def _profile_and_route(self, base_url='https://old.example/simple/', pattern='test-pkg'):
        registry = NativePackageRegistry(
            name='Private PyPI R4', ecosystem='pypi', protocol='pypi_simple',
            base_url=base_url, auth_type='none', enabled=True)
        self.db.session.add(registry); self.db.session.flush()
        route = NativePackageRegistryRoute(
            name='route-r4', registry_id=registry.id, ecosystem='pypi',
            match_type='exact', pattern=pattern, enabled=True,
            fallback_policy='authoritative')
        self.db.session.add(route)
        self.db.session.commit()
        return registry, route

    def test_a_check_starting_after_a_route_change_resolves_the_new_source(self):
        """Round3 repro. Bumping the ROW's generation does not help a check that
        starts after the change: it reads the new generation, so its fence
        passes — and then takes its endpoint from a catalog snapshot describing
        the source the admin just replaced."""
        from services.package_registry_service import RegistryCatalog
        from services.no_fix_auto_ra_service import _registry_check_spec
        registry, route = self._profile_and_route()
        f = self._create_finding(title='stale snapshot')
        row = self._tracking(f, ecosystem='pypi', package_name='test-pkg', status='pending')

        catalog = RegistryCatalog(self.db.session)          # taken before the change
        registry.base_url = 'https://new.example/simple/'
        self.db.session.commit()
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        requeue_rows_for_registry_route(self.db.session, route)

        _key, targets, _catalog = _registry_check_spec(self.db.session, row, catalog)
        self.assertTrue(targets)
        self.assertEqual(targets[0].base_url, 'https://new.example/simple/',
                         'the check resolved the source that was just replaced')

    def test_a_routing_change_after_resolution_discards_the_answer(self):
        """The other half. Rebuilding a stale snapshot closes the window before
        resolution; the routing can also move AFTER the targets are resolved and
        before the decision lands, and that write must not stand."""
        import services.no_fix_auto_ra_service as svc
        from services.package_registry_service import bump_routing_revision
        self._profile_and_route()
        f = self._create_finding(title='routing moved mid-check')
        row = self._tracking(f, ecosystem='pypi', package_name='test-pkg', status='pending')
        row_id = row.id

        def move_the_routing(tracking_row, targets):
            from sqlalchemy.orm import Session as _S
            other = _S(bind=self.db.session.get_bind())
            try:
                bump_routing_revision(other, commit=True)
            finally:
                other.close()
            return RegistryCheckResult(ok=True, latest_version=None, error=None)

        with patch.object(svc, '_run_registry_check_spec', side_effect=move_the_routing):
            svc._perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.db.session.expire_all()
        fresh = self.db.session.get(NativeNoFixAutoRA, row_id)
        self.assertIsNone(fresh.outcome,
                          'a verdict from the replaced source became the decision')
        self.assertEqual(fresh.status, 'pending',
                         'the row was left claimed instead of being returned to the queue')

    def test_disabling_a_profile_invalidates_answers_gathered_through_it(self):
        """A disabled profile is not a rename either. Same generation, same
        consequence: what it answered is no longer authoritative."""
        from services.package_registry_service import (RegistryCatalog,
                                                       bump_routing_revision)
        registry, _route = self._profile_and_route()
        catalog = RegistryCatalog(self.db.session)
        registry.enabled = False
        bump_routing_revision(self.db.session)
        self.db.session.commit()
        self.assertTrue(catalog.is_stale(self.db.session))

    def test_the_routing_generation_is_part_of_the_cache_key(self):
        """A result cached earlier in the same sweep was gathered from the
        previous source. Reusing it reintroduces exactly the stale answer the
        rebuild avoids."""
        from services.package_registry_service import (RegistryCatalog,
                                                       bump_routing_revision)
        from services.no_fix_auto_ra_service import _registry_check_spec
        self._profile_and_route()
        f = self._create_finding(title='cache key')
        row = self._tracking(f, ecosystem='pypi', package_name='test-pkg', status='pending')

        before, _t, _c = _registry_check_spec(self.db.session, row, RegistryCatalog(self.db.session))
        bump_routing_revision(self.db.session)
        self.db.session.commit()
        after, _t2, _c2 = _registry_check_spec(self.db.session, row, RegistryCatalog(self.db.session))
        self.assertNotEqual(before, after)

    def test_a_route_change_blocks_rows_the_bounded_pass_has_not_reached(self):
        """The requeue is bounded, so a row past the limit keeps its old
        generation. The routing revision has to stop it anyway — otherwise the
        bound decides which rows get to keep trusting a replaced source."""
        import services.no_fix_auto_ra_service as svc
        from services.package_registry_service import RegistryCatalog
        _registry, route = self._profile_and_route()
        rows = []
        for i in range(3):
            f = self._create_finding(title=f'beyond the bound {i}')
            rows.append(self._tracking(f, ecosystem='pypi', package_name='test-pkg',
                                       status='check_failed'))
        stale_catalog = RegistryCatalog(self.db.session)
        resolved_at = stale_catalog.routing_revision

        svc.requeue_rows_for_registry_route(self.db.session, route, limit=1)

        untouched = [r for r in rows if r.identity_version == 0]
        self.assertTrue(untouched, 'the bound did not leave any row behind')
        self.db.session.expire_all()
        target = self.db.session.get(NativeNoFixAutoRA, untouched[0].id)
        self.assertFalse(
            svc._hold_identity(self.db.session, target, target.identity_version,
                               expected_routing=resolved_at),
            'a row the bounded pass never reached still accepted the old routing')


if __name__ == '__main__':
    unittest.main()
