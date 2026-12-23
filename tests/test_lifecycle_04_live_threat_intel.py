"""
Lifecycle 04 — EPSS/KEV tek doğruluk kaynağı testleri.

Test Senaryoları:
1. Finding EPSS=0.1, KEV=False; canlı intel EPSS=0.9, KEV=True => urgent olur ve
   her otomatik kapatma yolu (no-fix, AI auto-FP, generic auto-RA policy) engellenir.
2. Canlı False/0 otoritedir (missing sayılmaz), intel satırı yoksa legacy fallback
   provenance'ıyla kullanılır, CVE'siz finding hata değildir.
3. KEV eklendiğinde otomatik RA anında geri alınır; insan RA'sı geri alınmaz,
   eskalasyon + audit üretilir; FP/mitigated gibi bağımsız durumlar korunur.
4. Skorlama hatası fail-closed: intel_scored_at güncellenmez, otomatik kapatma bloke.
5. Bounded recompute: batch/cap ayarlarına uyar, tekrar çalıştırma idempotenttir.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


from services.threat_intel_service import RA_ORIGIN_AUTO_RULE  # noqa: E402


def _naive_utc(dt=None):
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)

from tests import pg_support


class Lifecycle04ThreatIntelTestCase(unittest.TestCase):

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
        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool, NativeTest, NativePrioritizationEngine)
        self.db = _db

        portfolio = NativeProduct(name="Portfolio")
        self.db.session.add(portfolio); self.db.session.flush()
        self.project = NativeProject(name="Proj", prod_type_id=portfolio.id,
                                     criticality='high', internet_accessible=True)
        self.db.session.add(self.project); self.db.session.flush()
        env = NativeEnvironment(name="prod", product_id=self.project.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        self.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(self.test); self.db.session.flush()

        if not self.db.session.query(NativePrioritizationEngine).filter_by(is_default=True).first():
            self.db.session.add(NativePrioritizationEngine(name="Default", is_default=True))
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ------------------------------------------------------------

    def _finding(self, cve="CVE-2021-44228", epss=0.1, kev=False, **kw):
        from models.native import NativeFinding
        kw.setdefault('severity', 'High')
        kw.setdefault('active', True)
        kw.setdefault('risk_level', 'medium')
        kw.setdefault('component_version', '1.0.0')
        kw.setdefault('mitigation', '')
        kw.setdefault('tags', ['sca'])
        kw.setdefault('intel_scored_at', _naive_utc())
        f = NativeFinding(test_id=self.test.id, title="F", date=date.today(),
                          cve=cve, epss_score=epss, kev_listed=kev, **kw)
        self.db.session.add(f); self.db.session.commit()
        return f

    def _intel(self, cve="CVE-2021-44228", epss=0.9, kev=True, updated_at=None):
        from models.native import NativeVulnIntel
        row = NativeVulnIntel(cve=cve, epss_score=epss, kev_listed=kev)
        if updated_at is not None:
            row.updated_at = updated_at
        self.db.session.add(row); self.db.session.commit()
        return row

    # -----------------------------------------------------------------------
    # 1. Live intel is authoritative and is no longer masked
    # -----------------------------------------------------------------------

    def test_live_kev_is_not_masked_by_a_nonzero_finding_epss(self):
        """The exact masking this task exists to remove: because the finding
        arrived with epss_score=0.1, the old resolver never consulted the live
        table at all, so a later KEV listing stayed invisible forever."""
        from services.threat_intel_service import resolve_intel, SOURCE_INTEL
        f = self._finding(epss=0.1, kev=False)
        self._intel(epss=0.9, kev=True)

        intel = resolve_intel(f, session=self.db.session)
        self.assertTrue(intel.kev)
        self.assertAlmostEqual(intel.epss, 0.9)
        self.assertEqual(intel.kev_source, SOURCE_INTEL)
        self.assertEqual(intel.epss_source, SOURCE_INTEL)

    def test_live_kev_forces_urgent_on_rescore(self):
        from services.priority_service import recompute_finding_priority
        f = self._finding(epss=0.1, kev=False)
        self._intel(epss=0.9, kev=True)

        self.assertTrue(recompute_finding_priority(f, self.project, self.db.session))
        self.db.session.commit()
        self.assertEqual(f.risk_level, 'urgent')

    def test_every_automatic_close_path_is_blocked_by_live_kev(self):
        from services.threat_intel_service import auto_action_blocker, BLOCK_KEV
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        f = self._finding(epss=0.1, kev=False)
        self._intel(epss=0.9, kev=True)

        self.assertEqual(auto_action_blocker(f, session=self.db.session), BLOCK_KEV)
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible, "no-fix auto-RA must not accept a live-KEV finding")
        self.assertIn("KEV", reason)

    def test_ai_auto_fp_gate_blocks_live_kev(self):
        from models.dashboard import AIReview
        from services.ai_review_service import get_auto_fp_gate_status
        f = self._finding(epss=0.1, kev=False)
        self._intel(epss=0.9, kev=True)
        review = AIReview(
            finding_id=f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            verdict='flagged', assessment='false_positive', confidence=0.99,
            evidence_quality='authoritative', reason_code='advisory_package_mismatch',
            missing_evidence_json='[]', parse_mode='strict_json', machine_verified=True,
        )
        self.db.session.add(review)
        # ADV-22: a current mismatch, so the refusal under test is the KEV one.
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=f.id, verdict='mismatch'))
        self.db.session.commit()

        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_FP_AUTO_APPLY_ENABLED', '1')
        settings.set('AI_FP_MIN_ASSESSED_SAMPLES', '0')
        settings.set('AI_FP_MIN_PRECISION', '0')

        status = get_auto_fp_gate_status(review, f, settings)
        self.assertFalse(status['eligible'])
        self.assertIn('KEV', status['reason'])

    # -----------------------------------------------------------------------
    # 2. False/0 are answers; missing intel falls back with provenance
    # -----------------------------------------------------------------------

    def test_live_false_and_zero_are_authoritative_not_missing(self):
        """A CVE removed from the KEV catalog must be able to clear a finding's
        stale kev_listed=True — 'False' from the live table is an answer."""
        from services.threat_intel_service import resolve_intel, SOURCE_INTEL
        f = self._finding(epss=0.7, kev=True)
        self._intel(epss=0.0, kev=False)

        intel = resolve_intel(f, session=self.db.session)
        self.assertFalse(intel.kev)
        self.assertEqual(intel.epss, 0.0)
        self.assertEqual(intel.kev_source, SOURCE_INTEL)
        self.assertEqual(intel.epss_source, SOURCE_INTEL)

    def test_null_live_epss_is_no_epss_not_the_first_found_value(self):
        # FDI-10: the finding's column is the EPSS when first found, never a
        # stand-in for today's value.
        from services.threat_intel_service import resolve_intel, SOURCE_NONE, SOURCE_INTEL
        f = self._finding(epss=0.42, kev=False)
        self._intel(epss=None, kev=True)

        intel = resolve_intel(f, session=self.db.session)
        self.assertEqual(intel.epss, 0.0)
        self.assertEqual(intel.epss_source, SOURCE_NONE)
        self.assertAlmostEqual(intel.epss_first_found, 0.42)
        self.assertTrue(intel.kev)
        self.assertEqual(intel.kev_source, SOURCE_INTEL, "KEV always has a live answer when a row exists")

    def test_no_intel_row_keeps_the_kev_fallback_but_not_epss(self):
        # FDI-10: no live row means no EPSS; the KEV column still applies,
        # labelled, because it can only add a block.
        from services.threat_intel_service import resolve_intel, SOURCE_FINDING, SOURCE_NONE
        f = self._finding(epss=0.3, kev=True)
        intel = resolve_intel(f, session=self.db.session)
        self.assertFalse(intel.has_intel_row)
        self.assertEqual(intel.epss, 0.0)
        self.assertEqual(intel.epss_source, SOURCE_NONE)
        self.assertAlmostEqual(intel.epss_first_found, 0.3)
        self.assertTrue(intel.kev)
        self.assertEqual(intel.kev_source, SOURCE_FINDING)

    def test_finding_without_cve_is_not_an_error(self):
        from services.threat_intel_service import resolve_intel, SOURCE_NONE
        f = self._finding(cve=None, epss=None, kev=False)
        intel = resolve_intel(f, session=self.db.session)
        self.assertFalse(intel.has_intel_row)
        self.assertEqual(intel.epss, 0.0)
        self.assertFalse(intel.kev)
        self.assertEqual(intel.epss_source, SOURCE_NONE)

    def test_unscored_finding_is_never_read_as_low(self):
        from services.threat_intel_service import auto_action_blocker, BLOCK_UNSCORED
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        f = self._finding(risk_level=None)
        self.assertEqual(auto_action_blocker(f, session=self.db.session), BLOCK_UNSCORED)
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)

    def test_bulk_map_miss_means_no_row_not_a_second_lookup(self):
        from services.threat_intel_service import resolve_intel
        f = self._finding(epss=0.2, kev=False)
        self._intel(epss=0.9, kev=True)
        # An explicit map that does not contain this CVE means "no live row".
        intel = resolve_intel(f, vuln_intel_map={})
        self.assertFalse(intel.has_intel_row)
        self.assertFalse(intel.kev)

    # -----------------------------------------------------------------------
    # 3. Acceptance reconciliation when intel changes
    # -----------------------------------------------------------------------

    def _accept(self, finding, name, origin=None):
        """An approved acceptance covering `finding`.

        `origin` is what makes it automatic or human — deliberately NOT the
        name. The name used to decide this, which meant an owner could grant
        the scheduler permission to revoke their own decision by typing a
        title. Passing origin=None models a legacy row whose origin was never
        recorded: unknown, and therefore never auto-revocable.
        """
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name=name, status='approved', origin=origin)
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id,
                                                        finding_id=finding.id))
        finding.risk_accepted = True
        finding.active = False
        self.db.session.commit()
        return ra

    def test_new_kev_retires_an_automatic_acceptance_immediately(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        f = self._finding(epss=0.1, kev=False)
        ra = self._accept(f, "Auto-Rule: low severity sweep", origin=RA_ORIGIN_AUTO_RULE)
        self._intel(epss=0.9, kev=True)

        summary = _recompute_findings_for_cves({f.cve}, self.db.session)
        self.db.session.expire_all()

        self.assertIn(ra.id, summary['revoked_ras'])
        self.assertEqual(ra.status, 'rejected')
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active, "the finding must come back into the open queue")
        self.assertEqual(f.risk_level, 'urgent')

    def test_new_kev_escalates_a_human_acceptance_without_revoking_it(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        from models.dashboard import AuditLog
        f = self._finding(epss=0.1, kev=False)
        ra = self._accept(f, "Accepted by the platform team until Q3")
        self._intel(epss=0.9, kev=True)

        summary = _recompute_findings_for_cves({f.cve}, self.db.session)
        self.db.session.expire_all()

        self.assertEqual(summary['revoked_ras'], [])
        self.assertIn(ra.id, summary['escalated_ras'])
        self.assertEqual(ra.status, 'approved', "a human decision is not revoked by automation")
        self.assertTrue(f.risk_accepted)

        audit = self.db.session.query(AuditLog).filter_by(
            action='risk_acceptance_escalated_threat_intel', target_id=str(ra.id)).first()
        self.assertIsNotNone(audit, "the escalation must leave an audit trail")

    def test_revocation_does_not_reopen_a_false_positive(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        f = self._finding(epss=0.1, kev=False)
        ra = self._accept(f, "Auto-Rule: sweep", origin=RA_ORIGIN_AUTO_RULE)
        f.false_p = True
        self.db.session.commit()
        self._intel(epss=0.9, kev=True)

        _recompute_findings_for_cves({f.cve}, self.db.session)
        self.db.session.expire_all()

        self.assertEqual(ra.status, 'rejected')
        self.assertFalse(f.active, "an unrelated false-positive decision outranks the reopen")

    def test_revocation_keeps_the_finding_closed_under_another_acceptance(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        f = self._finding(epss=0.1, kev=False)
        auto_ra = self._accept(f, "Auto-Rule: sweep", origin=RA_ORIGIN_AUTO_RULE)
        human_ra = self._accept(f, "Accepted by the platform team")
        self._intel(epss=0.9, kev=True)

        _recompute_findings_for_cves({f.cve}, self.db.session)
        self.db.session.expire_all()

        self.assertEqual(auto_ra.status, 'rejected')
        self.assertEqual(human_ra.status, 'approved')
        self.assertTrue(f.risk_accepted, "still covered by the human acceptance")
        self.assertFalse(f.active)

    def test_unaccepted_finding_needs_no_reconciliation(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        f = self._finding(epss=0.1, kev=False)
        self._intel(epss=0.9, kev=True)
        summary = _recompute_findings_for_cves({f.cve}, self.db.session)
        self.assertEqual(summary['revoked_ras'], [])
        self.assertEqual(summary['escalated_ras'], [])
        self.assertEqual(summary['recomputed'], 1)

    # -----------------------------------------------------------------------
    # 4. Fail-closed on scoring failure / stale score
    # -----------------------------------------------------------------------

    def test_failed_rescore_leaves_the_finding_blocked_not_closable(self):
        from services import priority_service
        from services.priority_service import recompute_finding_priority
        from services.threat_intel_service import auto_action_blocker, BLOCK_STALE_SCORE
        from services.no_fix_auto_ra_service import is_no_fix_eligible

        f = self._finding(epss=0.1, kev=False, intel_scored_at=_naive_utc(
            datetime.now(timezone.utc) - timedelta(days=30)))
        # Live intel that says nothing alarming — the point is the failure, not KEV.
        self._intel(epss=0.2, kev=False)

        with patch.object(priority_service, 'compute_priority', side_effect=RuntimeError("scoring blew up")):
            ok = recompute_finding_priority(f, self.project, self.db.session)
        self.assertFalse(ok, "a scoring failure must be reported, not swallowed as success")

        self.db.session.commit()
        self.assertEqual(auto_action_blocker(f, session=self.db.session), BLOCK_STALE_SCORE)
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible, "a finding scored on stale intel must not be auto-accepted")
        self.assertIn("rescore", reason)

    def test_never_scored_finding_with_live_intel_is_treated_as_stale(self):
        from services.threat_intel_service import is_score_stale, resolve_intel
        f = self._finding(intel_scored_at=None)
        self._intel(epss=0.2, kev=False)
        self.assertTrue(is_score_stale(f, resolve_intel(f, session=self.db.session)))

    def test_a_fresh_score_is_not_stale(self):
        from services.threat_intel_service import auto_action_blocker
        self._intel(epss=0.2, kev=False,
                    updated_at=_naive_utc(datetime.now(timezone.utc) - timedelta(hours=1)))
        f = self._finding(epss=0.1, kev=False)
        self.assertIsNone(auto_action_blocker(f, session=self.db.session))

    # -----------------------------------------------------------------------
    # 5. Bounded and idempotent recompute
    # -----------------------------------------------------------------------

    def test_recompute_is_capped_and_resumable(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        findings = [self._finding(cve=f"CVE-2020-{1000 + i}", epss=0.1, kev=False)
                    for i in range(5)]
        for f in findings:
            self._intel(cve=f.cve, epss=0.9, kev=True)

        # SET-02 B: the bounds are module constants, no longer settings.
        from unittest.mock import patch
        from services import vuln_intel_service
        cves = {f.cve for f in findings}
        with patch.object(vuln_intel_service, 'RECOMPUTE_BATCH_SIZE', 2), \
                patch.object(vuln_intel_service, 'RECOMPUTE_MAX_FINDINGS', 3):
            first = _recompute_findings_for_cves(cves, self.db.session)
        self.assertEqual(first['recomputed'], 3)
        self.assertTrue(first['capped'], "the run must stop at the cap")

        # Lifting the cap finishes the job; nothing is skipped or double-counted.
        with patch.object(vuln_intel_service, 'RECOMPUTE_MAX_FINDINGS', 100):
            second = _recompute_findings_for_cves(cves, self.db.session)
        self.assertEqual(second['recomputed'], 5)
        self.db.session.expire_all()
        for f in findings:
            self.db.session.refresh(f)
            self.assertEqual(f.risk_level, 'urgent')

    def test_recompute_is_idempotent(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        f = self._finding(epss=0.1, kev=False)
        ra = self._accept(f, "Auto-Rule: sweep", origin=RA_ORIGIN_AUTO_RULE)
        self._intel(epss=0.9, kev=True)

        first = _recompute_findings_for_cves({f.cve}, self.db.session)
        second = _recompute_findings_for_cves({f.cve}, self.db.session)
        self.db.session.expire_all()

        self.assertEqual(first['revoked_ras'], [ra.id])
        self.assertEqual(second['revoked_ras'], [],
                         "a second pass finds nothing left to revoke")
        self.assertEqual(ra.status, 'rejected')
        self.assertEqual(f.risk_level, 'urgent')

    def test_empty_changed_set_does_nothing(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        summary = _recompute_findings_for_cves(set(), self.db.session)
        self.assertEqual(summary['recomputed'], 0)

    def test_kev_ingest_rescored_findings_end_to_end(self):
        """The whole path: a KEV catalog upload marks the CVE, which rescores the
        finding to urgent and retires the automatic acceptance covering it."""
        import json
        from services.vuln_intel_service import ingest_kev_file
        f = self._finding(cve="CVE-2023-1234", epss=0.1, kev=False)
        ra = self._accept(f, "Auto-Rule: sweep", origin=RA_ORIGIN_AUTO_RULE)

        payload = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2023-1234", "dateAdded": "2026-09-01",
             "dueDate": "2026-09-20", "knownRansomwareCampaignUse": "Known"},
        ]}).encode()
        ingest_kev_file(payload, self.db.session, mode='manual')
        self.db.session.expire_all()

        self.assertEqual(f.risk_level, 'urgent')
        self.assertEqual(ra.status, 'rejected')
        self.assertTrue(f.active)


    # -----------------------------------------------------------------------
    # 6. Rework R1 — an unanswerable lookup is not an answer
    # -----------------------------------------------------------------------

    def test_single_lookup_failure_blocks_every_automatic_action(self):
        """R1: the lookup swallowed its exception and returned None, which is
        also what "this CVE has no intel" looks like. A legacy finding with
        kev_listed=False and risk_level 'low' therefore sailed through the gate
        during an intel outage."""
        from services.threat_intel_service import auto_action_blocker, BLOCK_INTEL_UNAVAILABLE
        from unittest.mock import Mock
        f = self._finding(epss=0.1, kev=False, risk_level='low')
        broken = Mock()
        broken.get.side_effect = RuntimeError('intel table unavailable')

        self.assertEqual(auto_action_blocker(f, session=broken), BLOCK_INTEL_UNAVAILABLE)

    def test_bulk_lookup_failure_blocks_every_automatic_action(self):
        """The bulk path returned a plain {} on failure — indistinguishable
        from "none of these CVEs have a row", so a whole batch scored during an
        outage lost KEV silently."""
        from services.threat_intel_service import auto_action_blocker, BLOCK_INTEL_UNAVAILABLE
        from services.priority_service import bulk_lookup_vuln_intel
        f = self._finding(epss=0.1, kev=False, risk_level='low')

        with patch('models.db.session.query', side_effect=RuntimeError('db down')):
            intel_map = bulk_lookup_vuln_intel([f.cve])
        self.assertTrue(intel_map.failed)
        self.assertEqual(auto_action_blocker(f, vuln_intel_map=intel_map), BLOCK_INTEL_UNAVAILABLE)

    def test_a_genuine_missing_row_is_not_a_failure(self):
        """The fallback must still work: no row for this CVE is an answer, and
        it must not block automation the way an outage does."""
        from services.threat_intel_service import auto_action_blocker, resolve_intel
        f = self._finding(cve='CVE-2099-0001', epss=0.1, kev=False, risk_level='low')

        intel = resolve_intel(f, session=self.db.session)
        self.assertFalse(intel.has_intel_row)
        self.assertFalse(intel.lookup_failed)
        self.assertIsNone(auto_action_blocker(f, session=self.db.session))

    # -----------------------------------------------------------------------
    # 7. Rework R2 — revoking a bundle reconciles all of its findings
    # -----------------------------------------------------------------------

    def _shared_auto_bundle(self, findings, name="Auto-Rule: sweep"):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name=name, status='approved', origin=RA_ORIGIN_AUTO_RULE)
        self.db.session.add(ra); self.db.session.flush()
        for f in findings:
            self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
            f.risk_accepted = True
            f.active = False
        self.db.session.commit()
        return ra

    def test_revoking_a_shared_bundle_releases_every_member(self):
        """R2: only the finding whose intel changed was reconciled. The bundle
        was rejected while its other findings stayed risk_accepted and closed —
        covered by no approved acceptance at all."""
        from services.threat_intel_service import revoke_or_escalate_acceptances
        a = self._finding()
        b = self._finding(cve='CVE-2021-45046')
        ra = self._shared_auto_bundle([a, b])

        revoked, _escalated = revoke_or_escalate_acceptances(self.db.session, a, 'new KEV')
        self.db.session.commit()

        self.db.session.expire_all()
        self.assertEqual(revoked, [ra.id])
        self.assertEqual(ra.status, 'rejected')
        for f in (a, b):
            self.assertFalse(f.risk_accepted, f"finding #{f.id} left accepted under a rejected bundle")
            self.assertTrue(f.active)

    def test_a_member_kept_closed_by_its_own_decision_is_not_reopened(self):
        from services.threat_intel_service import revoke_or_escalate_acceptances
        a = self._finding()
        b = self._finding(cve='CVE-2021-45046')
        self._shared_auto_bundle([a, b])
        b.false_p = True
        self.db.session.commit()

        revoke_or_escalate_acceptances(self.db.session, a, 'new KEV')
        self.db.session.commit()

        self.db.session.expire_all()
        self.assertFalse(b.risk_accepted)
        self.assertFalse(b.active, "the false positive is a separate decision and still holds")
        self.assertTrue(a.active)

    def test_an_oversized_bundle_is_escalated_rather_than_half_reconciled(self):
        from services.threat_intel_service import (revoke_or_escalate_acceptances,
                                                   MAX_REVOCATION_BUNDLE_SIZE)
        a = self._finding()
        ra = self._shared_auto_bundle([a])

        with patch('services.threat_intel_service.MAX_REVOCATION_BUNDLE_SIZE', 0):
            revoked, escalated = revoke_or_escalate_acceptances(self.db.session, a, 'new KEV')
        self.db.session.commit()

        self.db.session.expire_all()
        self.assertEqual(revoked, [])
        self.assertEqual(escalated, [ra.id])
        self.assertEqual(ra.status, 'approved', "never revoked without reconciling what it covers")
        self.assertTrue(a.risk_accepted)
        self.assertGreater(MAX_REVOCATION_BUNDLE_SIZE, 0)

    # -----------------------------------------------------------------------
    # 8. Rework R3 — origin is recorded, never read off the title
    # -----------------------------------------------------------------------

    def test_a_human_acceptance_titled_like_an_auto_rule_is_still_human(self):
        """R3: the prefix match made an editable title into authorization. A
        person could hand the scheduler permission to revoke their own decision
        just by naming it."""
        from services.threat_intel_service import (is_automatic_risk_acceptance,
                                                   revoke_or_escalate_acceptances,
                                                   RA_ORIGIN_HUMAN)
        f = self._finding()
        ra = self._accept(f, "Auto-Rule: human-chosen title", origin=RA_ORIGIN_HUMAN)

        self.assertFalse(is_automatic_risk_acceptance(ra, session=self.db.session))
        revoked, escalated = revoke_or_escalate_acceptances(self.db.session, f, 'new KEV')
        self.db.session.commit()
        self.assertEqual(revoked, [])
        self.assertEqual(escalated, [ra.id])
        self.db.session.expire_all()
        self.assertTrue(f.risk_accepted, "a human decision is escalated, never machine-revoked")

    def test_a_renamed_automatic_acceptance_keeps_its_origin(self):
        from services.threat_intel_service import is_automatic_risk_acceptance
        f = self._finding()
        ra = self._accept(f, "Auto-Rule: sweep", origin=RA_ORIGIN_AUTO_RULE)
        ra.name = "Quarterly acceptance, reviewed by security"
        self.db.session.commit()

        self.assertTrue(is_automatic_risk_acceptance(ra, session=self.db.session),
                        "renaming a machine decision must not launder it into a human one")

    def test_a_legacy_row_with_no_recorded_origin_is_never_auto_revoked(self):
        """Migration 073 deliberately leaves rows it cannot prove. Unknown
        origin means escalate, not revoke."""
        from services.threat_intel_service import (is_automatic_risk_acceptance,
                                                   revoke_or_escalate_acceptances)
        f = self._finding()
        ra = self._accept(f, "Auto-Rule: legacy sweep", origin=None)

        self.assertFalse(is_automatic_risk_acceptance(ra, session=self.db.session))
        revoked, escalated = revoke_or_escalate_acceptances(self.db.session, f, 'new KEV')
        self.db.session.commit()
        self.assertEqual(revoked, [])
        self.assertEqual(escalated, [ra.id])

    def test_a_no_fix_acceptance_is_automatic_through_its_link(self):
        from models.native import NativeNoFixAutoRA
        from services.threat_intel_service import is_automatic_risk_acceptance
        f = self._finding()
        ra = self._accept(f, "Auto: No Fix Available (left-pad)", origin=None)
        self.db.session.add(NativeNoFixAutoRA(
            finding_id=f.id, risk_acceptance_id=ra.id,
            package_name='left-pad', ecosystem='npm', installed_version='1.0.0'))
        self.db.session.commit()

        self.assertTrue(is_automatic_risk_acceptance(ra, session=self.db.session),
                        "the no-fix link is machine-written evidence, unlike the name")

    # --- AUDIT-09: the revocation and escalation rows name their actor and commit with the decision --------------

    def test_the_revocation_row_names_the_threat_intel_actor(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        from models.dashboard import AuditLog
        f = self._finding(epss=0.1, kev=False)
        ra = self._accept(f, "Auto-Rule: low severity sweep", origin=RA_ORIGIN_AUTO_RULE)
        self._intel(epss=0.9, kev=True)
        _recompute_findings_for_cves({f.cve}, self.db.session)
        row = self.db.session.query(AuditLog).filter_by(
            action='auto_ra_revoked_threat_intel', target_id=str(ra.id)).one()
        self.assertEqual((row.actor_type, row.user_name, row.user_role),
                         ('system', 'Threat intel refresh', 'system'))
        self.assertIsNone(row.ip_address)

    def test_the_escalation_row_names_the_threat_intel_actor(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        from models.dashboard import AuditLog
        f = self._finding(epss=0.1, kev=False)
        ra = self._accept(f, "Accepted by the platform team until Q3")
        self._intel(epss=0.9, kev=True)
        _recompute_findings_for_cves({f.cve}, self.db.session)
        row = self.db.session.query(AuditLog).filter_by(
            action='risk_acceptance_escalated_threat_intel', target_id=str(ra.id)).one()
        self.assertEqual((row.actor_type, row.user_name), ('system', 'Threat intel refresh'))

    def test_a_revocation_whose_audit_row_cannot_be_built_is_not_recorded(self):
        from services.vuln_intel_service import _recompute_findings_for_cves
        from models.dashboard import AuditLog
        from tests.audit_helpers import audit_row_fails_for
        f = self._finding(epss=0.1, kev=False)
        ra = self._accept(f, "Auto-Rule: low severity sweep", origin=RA_ORIGIN_AUTO_RULE)
        self._intel(epss=0.9, kev=True)
        with audit_row_fails_for('auto_ra_revoked_threat_intel'):
            _recompute_findings_for_cves({f.cve}, self.db.session)
        self.db.session.expire_all()
        self.assertEqual(ra.status, 'approved', 'no revocation without its audit row')
        self.assertTrue(f.risk_accepted)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(
            action='auto_ra_revoked_threat_intel').count(), 0)


if __name__ == '__main__':
    unittest.main()
