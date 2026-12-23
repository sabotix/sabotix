"""
Lifecycle 07 — Kesin Tarama Gözlemleri, Deterministik Yeniden Açma ve Pipeline İzolasyonu Testleri.

Kapsam:
1. NativeFindingObservation kaydı: 'new', 'seen_unchanged', 'seen_updated', 'reactivated', 'closed' durumlarının doğrulanması.
2. Deterministik Reopen & Decision Preservation:
   - Tarayıcının tekrar bulduğu mitigated finding'in reactivated olması.
   - Human/policy kararı ile kapatılmış (false_p=True veya risk_accepted=True) bulguların
     tarayıcı tarafından tekrar görülse bile REOPEN EDİLMEMESİ, durumunun korunması ve kopyalanmaması.
   - do_not_reactivate=True bayrağının finding'i kopyalamadan (force create duplicate etmeden) kapalı tutması.
3. Stream İzolasyonu ve branch_tag Desteği:
   - Branch provenance bilgisidir; aynı environment/tool/title/service ortak lifecycle kullanır.
   - Farklı environment/tool/title/service sınırları korunur.
4. Out-of-Order / Late-Arrival Scan Koruması:
   - Aynı stream'de daha yeni tarihli tamamlanmış bir tarama varsa, eski tarihli gecikmiş bir taramanın
     yeni taramada bulunan bulguları kapatmaması.
5. Tekrarlı Pipeline Retry / Idempotency:
   - Aynı commit_hash, build_id ve stream bilgisiyle tekrar eden importların mükerrer Test oluşturmayıp
     mevcut import kaydını dönmesi.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from app import create_app
from models import (
    db, NativeFinding, NativeFindingObservation, NativeTest, NativeTestImport,
    NativeProduct, NativeProject, NativeEnvironment
)
from services.import_service import ImportService
from services.findings_service import FindingsService


def _file(content) -> io.BytesIO:
    if isinstance(content, str):
        content = content.encode()
    return io.BytesIO(content)


TRIVY_REPORT_1 = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app:v1",
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2021-0001", "PkgName": "lodash",
             "InstalledVersion": "4.17.15", "Severity": "HIGH", "Description": "vuln 1"},
            {"VulnerabilityID": "CVE-2021-0002", "PkgName": "express",
             "InstalledVersion": "4.17.0", "Severity": "MEDIUM", "Description": "vuln 2"},
        ],
    }],
}).encode()

TRIVY_REPORT_ONLY_1 = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app:v2",
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2021-0001", "PkgName": "lodash",
             "InstalledVersion": "4.17.15", "Severity": "HIGH", "Description": "vuln 1 updated description"},
        ],
    }],
}).encode()

from tests import pg_support


class TestLifecycle07ScanObservationsAndLifecycle(unittest.TestCase):
    def setUp(self):

        pg_support.reset_schema()

        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_observation_records_created(self, mock_ai, mock_notif):
        """Her importta bulgular için observation kaydı oluşturulur."""
        svc = ImportService(db.session)

        # 1. İlk import
        imp1 = svc.import_scan(
            product_name="SecApp",
            project_name="backend",
            environment_name="main",
            scan_type="Trivy Scan",
            file_obj=_file(TRIVY_REPORT_1),
            filename="trivy.json",
            branch_tag="main",
            commit_hash="c111",
            # A comparable run position: "b1"/"b2" are not integers, and under the
            # run-ordering contract an undeclared position is not authority to close.
            build_id="1",
        )

        obs1 = db.session.query(NativeFindingObservation).filter_by(test_import_id=imp1.id).all()
        self.assertEqual(len(obs1), 2)
        for o in obs1:
            self.assertEqual(o.outcome, 'new')
            self.assertIsNotNone(o.evidence_fingerprint)
            self.assertEqual(o.commit_hash, "c111")
            self.assertEqual(o.build_id, "1")

        # 2. Re-import (CVE-2 kaldırılmış, CVE-1 description güncellenmiş)
        imp2 = svc.reimport_scan(
            product_name="SecApp",
            project_name="backend",
            environment_name="main",
            scan_type="Trivy Scan",
            file_obj=_file(TRIVY_REPORT_ONLY_1),
            filename="trivy.json",
            branch_tag="main",
            commit_hash="c222",
            build_id="2",
            close_old_findings=True,
        )

        obs2 = db.session.query(NativeFindingObservation).filter_by(test_import_id=imp2.id).all()
        # 1 updated/seen, 1 closed -> toplam 2 observation
        self.assertEqual(len(obs2), 2)
        outcomes = {o.outcome for o in obs2}
        self.assertIn('closed', outcomes)
        self.assertIn('seen_updated', outcomes)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_observation_history_resolves_scan_tool_name(self, mock_ai, mock_notif):
        """Finding detail can render the scanner captured by an observation."""
        svc = ImportService(db.session)
        svc.import_scan(
            product_name="SecApp",
            project_name="backend",
            environment_name="main",
            scan_type="Trivy Scan",
            file_obj=_file(TRIVY_REPORT_1),
            filename="trivy.json",
            branch_tag="main",
            commit_hash="c111",
            build_id="1",
        )

        finding = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0001").one()
        observations = FindingsService(db.session).get_finding_observations(finding.id)

        self.assertEqual(observations[0]["tool_name"], "Trivy Scan")

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_duplicate_rows_in_one_reimport_write_one_observation(self, mock_ai, mock_notif):
        """Two scanner rows resolving to one canonical finding are one
        observation and one tally, not a unique-constraint failure."""
        svc = ImportService(db.session)
        svc.import_scan(
            product_name="SecApp",
            project_name="backend",
            environment_name="main",
            scan_type="Trivy Scan",
            file_obj=_file(TRIVY_REPORT_ONLY_1),
            filename="trivy.json",
            branch_tag="main",
            build_id="1",
        )

        duplicate_report = json.loads(TRIVY_REPORT_ONLY_1)
        vulnerability = duplicate_report["Results"][0]["Vulnerabilities"][0]
        duplicate_report["Results"][0]["Vulnerabilities"].append(dict(vulnerability))
        result = svc.reimport_scan(
            product_name="SecApp",
            project_name="backend",
            environment_name="main",
            scan_type="Trivy Scan",
            file_obj=_file(json.dumps(duplicate_report)),
            filename="trivy.json",
            branch_tag="main",
            build_id="2",
            close_old_findings=True,
        )

        finding = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0001").one()
        observations = db.session.query(NativeFindingObservation).filter_by(
            test_import_id=result.id,
            finding_id=finding.id,
        ).all()
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0].outcome, 'seen_unchanged')
        self.assertEqual(result.findings_untouched, 1)
        self.assertEqual(result.findings_new, 0)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_reopen_clean_mitigated_finding(self, mock_ai, mock_notif):
        """Tarayıcı tarafından kapatılmış normal bir bulgu raporda tekrar görünürse reactivated olur."""
        svc = ImportService(db.session)

        # 1. Import
        svc.import_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", build_id="1",
        )

        # 2. Reimport with only 1 -> CVE-2 closes. A run that wants to close has
        # to declare its position, or it cannot be shown to be the latest.
        svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_ONLY_1), filename="trivy.json",
            branch_tag="main", close_old_findings=True, build_id="2",
        )

        f2 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0002").one()
        self.assertFalse(f2.active)
        self.assertIsNotNone(f2.mitigated)

        # 3. Reimport with both again -> CVE-2 reactivates
        imp3 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", close_old_findings=True, build_id="3",
        )

        f2_reopened = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0002").one()
        self.assertTrue(f2_reopened.active)
        self.assertIsNone(f2_reopened.mitigated)

        # Observation outcome should be reactivated
        obs = db.session.query(NativeFindingObservation).filter_by(
            test_import_id=imp3.id, finding_id=f2.id
        ).one()
        self.assertEqual(obs.outcome, 'reactivated')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_preserve_false_positive_and_risk_accepted_on_reimport(self, mock_ai, mock_notif):
        """Human/policy kararı ile kapatılmış (false_p veya risk_accepted) bulgular tekrar raporda çıksa bile reopen edilmez."""
        svc = ImportService(db.session)

        # 1. Initial import
        svc.import_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main",
        )

        f1 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0001").one()
        f2 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0002").one()

        # Mark f1 as False Positive
        f1.active = False
        f1.false_p = True

        # Mark f2 as Risk Accepted
        f2.active = False
        f2.risk_accepted = True
        db.session.commit()

        # 2. Reimport with same report
        svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", close_old_findings=True,
        )

        f1_after = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0001").one()
        f2_after = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0002").one()

        # Both MUST stay inactive and preserve their flags
        self.assertFalse(f1_after.active)
        self.assertTrue(f1_after.false_p)
        self.assertFalse(f2_after.active)
        self.assertTrue(f2_after.risk_accepted)

        # No duplicate findings should be created
        total_findings = db.session.query(NativeFinding).count()
        self.assertEqual(total_findings, 2)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_do_not_reactivate_does_not_duplicate_finding(self, mock_ai, mock_notif):
        """do_not_reactivate=True inactive bulguyu kopyalamadan inactive tutar."""
        svc = ImportService(db.session)

        # 1. Initial import
        svc.import_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main",
        )

        f1 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0001").one()
        f1.active = False
        db.session.commit()

        # 2. Reimport with do_not_reactivate=True
        svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", do_not_reactivate=True,
        )

        # MUST not create a second finding for CVE-1
        all_cve1 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0001").all()
        self.assertEqual(len(all_cve1), 1)
        self.assertFalse(all_cve1[0].active)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_cross_branch_reimport_shares_environment_lifecycle(self, mock_ai, mock_notif):
        """Aynı ortamda farklı branch'lerden gelen yetkili tarama bulguları kapatabilir (2026-09-11 sözleşmesi)."""
        svc = ImportService(db.session)

        # Branch 1: main has CVE-1 and CVE-2
        svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", build_id="1",
        )

        # Branch 2: feature in same environment has only CVE-1, with close_old_findings=True
        res2 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_ONLY_1), filename="trivy.json",
            branch_tag="feature-x", build_id="2", close_old_findings=True,
        )
        self.assertEqual(res2.findings_closed, 1)

        # Finding on main (CVE-2) is now closed
        main_test = db.session.query(NativeTest).filter_by(branch_tag="main").one()
        f2_main = db.session.query(NativeFinding).filter_by(test_id=main_test.id, cve="CVE-2021-0002").one()
        self.assertFalse(f2_main.active)
        self.assertIsNotNone(f2_main.mitigated)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_out_of_order_late_arrival_scan_protection(self, mock_ai, mock_notif):
        """Daha yeni bir tarama tamamlandıktan sonra gelen eski tarihli tarama bulguları kapatamaz."""
        svc = ImportService(db.session)

        # 1. Scan at Day 10 with CVE-1 and CVE-2
        imp1 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", scan_date=date.today(),
        )

        imp1.status = 'ok'
        db.session.commit()

        # 2. Now an out-of-order older pipeline run arrives from yesterday (only CVE-1)
        imp_old = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_ONLY_1), filename="trivy.json",
            branch_tag="main", close_old_findings=True,
            scan_date=date.today() - timedelta(days=1),
        )

        # The findings from the newer scan must NOT have been closed
        f2 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0002").one()
        self.assertTrue(f2.active)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_idempotent_retry_returns_existing_test_import(self, mock_ai, mock_notif):
        """Aynı commit_hash ve build_id ile tekrar eden import mükerrer Test yaratmaz."""
        svc = ImportService(db.session)

        imp1 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash="c_abc123", build_id="b_999",
        )

        test_count_1 = db.session.query(NativeTest).count()

        # Retry import with exact same commit and build
        imp2 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash="c_abc123", build_id="b_999",
        )

        test_count_2 = db.session.query(NativeTest).count()

        self.assertEqual(test_count_1, test_count_2)
        self.assertEqual(imp1.id, imp2.id)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_changed_artifact_same_pipeline_is_separate_scan(self, mock_ai, mock_notif):
        """Aynı commit_hash ve build_id olsa dahi farklı artifact içeriği gelirse yeni import oluşturulur."""
        svc = ImportService(db.session)

        imp1 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash="c_abc123", build_id="b_999",
        )

        imp2 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_ONLY_1), filename="trivy.json",
            branch_tag="main", commit_hash="c_abc123", build_id="b_999",
        )

        self.assertNotEqual(imp1.id, imp2.id)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_idempotent_retry_midnight_boundary_and_import_support(self, mock_ai, mock_notif):
        """R2: Retry yalnız is_reimport ve aynı günle sınırlı değildir; midnight geçişinde ve import_scan için de çalışır."""
        svc = ImportService(db.session)

        # 1. Initial import_scan (not reimport) yesterday
        yesterday = date.today() - timedelta(days=1)
        imp1 = svc.import_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash="c_midnight123", build_id="b_midnight456",
            scan_date=yesterday,
        )

        test_count_1 = db.session.query(NativeTest).count()

        # 2. Retry arriving today (crossing midnight boundary) with same commit_hash and build_id
        imp2 = svc.import_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash="c_midnight123", build_id="b_midnight456",
            scan_date=date.today(),
        )

        test_count_2 = db.session.query(NativeTest).count()

        self.assertEqual(test_count_1, test_count_2, "Midnight retry must not create a duplicate NativeTest")
        self.assertEqual(imp1.id, imp2.id, "Midnight retry must return existing NativeTestImport")

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_r3_import_verify_reimport_freshness_lifecycle(self, mock_ai, mock_notif):
        """R3: Import -> verify -> reimport ile yeni evidence gelince eski verification stale olur, provenance korunur."""
        from services.verification_service import record_verification, freshness, FRESH, STALE
        from services.source_provenance import resolve_source_ref
        svc = ImportService(db.session)

        commit_1 = "1" * 40
        commit_2 = "2" * 40

        # 1. Import scan at commit 1 — with a build id, so the later reimport
        # can be PROVEN newer (comparable run order).
        svc.import_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash=commit_1, build_id="100",
        )

        f1 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0001").one()
        self.assertEqual(resolve_source_ref(f1).ref, commit_1)

        # 2. Verify finding f1
        record_verification(db.session, f1, source="human", commit=True)
        db.session.refresh(f1)
        self.assertTrue(f1.verified)
        self.assertEqual(f1.verified_source, "human")
        self.assertEqual(freshness(f1), FRESH)

        # 3. Reimport at new commit 2 with updated evidence — and a build id,
        # so the run is PROVABLY the newest and may write canonical evidence.
        svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash=commit_2, build_id="500",
        )

        db.session.refresh(f1)
        # Source reference must track latest observation commit 2
        self.assertEqual(resolve_source_ref(f1).ref, commit_2)
        # Provenance must be preserved (verified flag, human source)
        self.assertTrue(f1.verified)
        self.assertEqual(f1.verified_source, "human")
        # But freshness must now be STALE because evidence changed
        self.assertEqual(freshness(f1), STALE)

        # 4. Tur 8 R3/R4: a build-id-less same-day arrival cannot prove its
        # position, so it is NOT the current source, writes no canonical
        # evidence, and does not change the verification's evidence base.
        commit_3 = "3" * 40
        svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash=commit_3,
        )
        db.session.refresh(f1)
        ref = resolve_source_ref(f1)
        self.assertNotEqual(ref.ref, commit_3)
        self.assertFalse(ref.immutable)
        self.assertTrue(f1.verified)
        self.assertEqual(f1.verified_source, "human")
        # And freshness cannot go back to FRESH on an unproven arrival: with
        # no provably-current scan the fingerprint is unknown, which reads as
        # "do not treat this as a current verification" just like STALE.
        from services.verification_service import UNKNOWN
        self.assertEqual(freshness(f1), UNKNOWN)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_r4_stream_serialization_and_out_of_order_safety(self, mock_ai, mock_notif):
        """R4: Aynı stream'e art arda veya out-of-order gelen taramalarda kanonik veri ezilmez ve belirsizlikte close-old çalışmaz."""
        svc = ImportService(db.session)

        # 1. Scan 1 at t=today with CVE-1 and CVE-2
        imp1 = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_1), filename="trivy.json",
            branch_tag="main", commit_hash="a"*40, build_id="100", scan_date=date.today(),
        )

        f2 = db.session.query(NativeFinding).filter_by(cve="CVE-2021-0002").one()
        self.assertTrue(f2.active)

        # 2. Out-of-order older pipeline (e.g. build 99 from yesterday) arrives with ONLY CVE-1 and close_old_findings=True
        imp_older = svc.reimport_scan(
            product_name="SecApp", project_name="backend", environment_name="main",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_REPORT_ONLY_1), filename="trivy.json",
            branch_tag="main", commit_hash="9"*40, build_id="99",
            close_old_findings=True,
            scan_date=date.today() - timedelta(days=2),
        )

        # Destructive close-old must have been skipped fail-closed: CVE-2 must remain ACTIVE
        db.session.refresh(f2)
        self.assertTrue(f2.active)


class Round6RunOrderingTestCase(unittest.TestCase):
    """Review round 5, R3/R4: arrival order is not run order."""

    def setUp(self):
        # This class used to build its own SQLite database per test; the reset
        # is what now gives each test the empty database it assumes.
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    _EMPTY = b'{"SchemaVersion":2,"ArtifactName":"app:latest","Results":[]}'

    #: The same two findings as TRIVY_REPORT_1, with lodash raised to CRITICAL.
    #: Used to see whether a run writes canonical evidence.
    _SEVERITY_BUMPED = json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": "app:v1",
        "Results": [{
            "Target": "package-lock.json",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2021-0001", "PkgName": "lodash",
                 "InstalledVersion": "4.17.15", "Severity": "CRITICAL",
                 "Description": "vuln 1"},
                {"VulnerabilityID": "CVE-2021-0002", "PkgName": "express",
                 "InstalledVersion": "4.17.0", "Severity": "MEDIUM",
                 "Description": "vuln 2"},
            ],
        }],
    }).encode()

    def _import(self, payload, **kw):
        svc = ImportService(db.session)
        kw.setdefault('product_name', 'SecApp')
        kw.setdefault('project_name', 'backend')
        kw.setdefault('environment_name', 'main')
        kw.setdefault('scan_type', 'Trivy Scan')
        kw.setdefault('branch_tag', 'main')
        reimport = kw.pop('reimport', False)
        call = svc.reimport_scan if reimport else svc.import_scan
        return call(file_obj=_file(payload), filename='trivy.json', **kw)

    def _active(self):
        return db.session.query(NativeFinding).filter_by(active=True).all()

    # -- R4: same-day ordering ---------------------------------------------

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_late_older_run_of_the_same_day_closes_nothing(self, _ai, _n):
        """Round14 repro. Within one scan_date the check ranked runs by when the
        report ARRIVED — and a late arrival, by definition, arrives last. So the
        answer to "did anything arrive after me?" was always No, and an old
        pipeline run closed the newer run's findings."""
        from datetime import date
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today())
        before = len(self._active())
        self.assertGreater(before, 0)

        self._import(self._EMPTY, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today(), reimport=True, close_old_findings=True)
        self.assertEqual(len(self._active()), before,
                         "a late older run closed the newer run's findings")

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_genuinely_newer_run_of_the_same_day_still_closes(self, _ai, _n):
        """The fix must not disable close-old for the run that really is latest."""
        from datetime import date
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today())
        self.assertGreater(len(self._active()), 0)

        self._import(self._EMPTY, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today(), reimport=True, close_old_findings=True,
                     # FDI-R6: the run declares what it scanned. `_EMPTY` names no
                     # class, and naming none is not authority over every class.
                     scan_scope='vuln')
        self.assertEqual(self._active(), [])

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_an_uncomparable_build_id_beside_a_declared_one_blocks_the_close(self, _ai, _n):
        """One run declares its position and the other does not. The evidence
        exists; ignoring it and closing anyway is the same mistake."""
        from datetime import date
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, build_id='200',
                     scan_date=date.today())
        before = len(self._active())

        self._import(self._EMPTY, commit_hash='b' * 40, build_id='release-candidate',
                     scan_date=date.today(), reimport=True, close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_stream_with_no_declared_run_positions_closes_nothing(self, _ai, _n):
        """Round15. This shipped the other way round — arrival order was used
        when nothing declared a position, on the argument that the safe rule
        disables close-old for any pipeline without build ids. Review reaffirmed
        the safe default and it is the right call: losing close-old is
        recoverable (the findings stay open, the next ordered run closes them),
        closing findings a later run still reports is not."""
        from datetime import date
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, scan_date=date.today())
        before = len(self._active())
        self.assertGreater(before, 0)
        self._import(self._EMPTY, commit_hash='b' * 40, scan_date=date.today(),
                     reimport=True, close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_legacy_deployment_can_opt_out_explicitly(self, _ai, _n):
        """Turning it off is an accepted risk for a legacy pipeline, not a
        neutral default."""
        from datetime import date
        from services.import_service import ImportService as _Svc
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, scan_date=date.today())
        self.assertGreater(len(self._active()), 0)
        with patch.object(_Svc, '_strict_run_ordering_required', return_value=False):
            # FDI-R6: `_EMPTY` names no scan class, so it can no longer close
            # anything on its own. The run declares the scope it actually
            # scanned — which is what a real pipeline does — so this test still
            # measures what it is about: the ordering-setting opt-out.
            self._import(self._EMPTY, commit_hash='b' * 40, scan_date=date.today(),
                         reimport=True, close_old_findings=True, scan_scope='vuln')
        self.assertEqual(self._active(), [])

    def test_an_unreadable_setting_does_not_authorize_a_destructive_close(self):
        """A settings lookup that fails says nothing about whether closing is
        safe, and an unreadable configuration is not permission to destroy
        state."""
        from unittest.mock import patch as _patch
        from services.import_service import ImportService as _Svc
        with _patch('services.settings_service.SettingsService',
                    side_effect=RuntimeError('settings unavailable')):
            self.assertTrue(_Svc._strict_run_ordering_required())

    def test_the_default_is_to_require_a_run_position(self):
        from services.import_service import ImportService as _Svc
        settings = self.app.config.get('SETTINGS_SERVICE')
        settings.set(_Svc.STRICT_RUN_ORDERING_SETTING, None)
        self.assertTrue(_Svc._strict_run_ordering_required())
        settings.set(_Svc.STRICT_RUN_ORDERING_SETTING, 'false')
        self.assertFalse(_Svc._strict_run_ordering_required())

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_an_unplaceable_run_may_still_record_what_it_saw(self, _ai, _n):
        """Refusing to CLOSE is not the same as refusing to observe. Writing
        evidence from a run we cannot place is not destructive, and blocking it
        would make every reimport from such a pipeline inert."""
        from datetime import date
        from models.native import NativeFindingObservation
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, scan_date=date.today())
        finding = self._active()[0]
        before = (db.session.query(NativeFindingObservation)
                  .filter_by(finding_id=finding.id).count())
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today(),
                     reimport=True, close_old_findings=True)
        after = (db.session.query(NativeFindingObservation)
                 .filter_by(finding_id=finding.id).count())
        self.assertGreater(after, before, 'the reimport recorded no observation at all')

    def test_only_a_comparable_build_id_counts_as_a_position(self):
        from services.import_service import ImportService as _Svc
        self.assertEqual(_Svc._run_ordering_key('42'), 42)
        self.assertEqual(_Svc._run_ordering_key(' 7 '), 7)
        self.assertIsNone(_Svc._run_ordering_key(''))
        self.assertIsNone(_Svc._run_ordering_key(None))
        self.assertIsNone(_Svc._run_ordering_key('2026.09.06-14'),
                          'text builds must not be compared as strings: "9" > "10"')

    # -- R3: one authoritative observation ---------------------------------

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_latest_scan_without_a_commit_does_not_borrow_an_older_one(self, _ai, _n):
        """Round14 repro. The resolver walked backwards until it found ANY
        observation with a commit, which answers "the most recent commit anybody
        ever recorded" — not "what did the current scan observe"."""
        from datetime import date, timedelta
        from services.source_provenance import resolve_source_ref
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40,
                     scan_date=date.today() - timedelta(days=1))
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, scan_date=date.today(), commit_hash=None,
                     reimport=True)
        db.session.refresh(finding)

        ref = resolve_source_ref(finding)
        self.assertFalse(ref.immutable,
                         'an older commit was presented as the revision just scanned')
        self.assertEqual(ref.historical, 'a' * 40,
                         'the older revision was lost rather than marked historical')
        self.assertIn('earlier scan', ref.detail)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_the_fingerprint_and_the_source_ref_agree_on_which_scan_is_current(self, _ai, _n):
        """Parity. Two separate sorts could pick different scans, and a
        fingerprint describing a different revision from the one under review is
        worse than no fingerprint."""
        from datetime import date, timedelta
        from services.source_provenance import resolve_source_ref, authoritative_observation
        from services.verification_service import evidence_fingerprint
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40,
                     scan_date=date.today() - timedelta(days=1))
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today(),
                     reimport=True)
        db.session.refresh(finding)

        current = authoritative_observation(finding)
        self.assertEqual(current.commit_hash, 'b' * 40)
        self.assertEqual(resolve_source_ref(finding).ref, 'b' * 40)

        first = evidence_fingerprint(finding)
        current.commit_hash = 'c' * 40
        db.session.commit()
        db.session.refresh(finding)
        self.assertNotEqual(evidence_fingerprint(finding), first)
        self.assertEqual(resolve_source_ref(finding).ref, 'c' * 40)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_missing_commit_makes_the_verification_stale_rather_than_fresh(self, _ai, _n):
        """A scan that recorded no commit changed the evidence base. Carrying the
        old commit into the fingerprint would keep the verification looking fresh
        against evidence nobody checked."""
        from datetime import date, timedelta
        from services.verification_service import evidence_fingerprint
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40,
                     scan_date=date.today() - timedelta(days=1))
        finding = self._active()[0]
        before = evidence_fingerprint(finding)
        self._import(TRIVY_REPORT_1, scan_date=date.today(), commit_hash=None,
                     reimport=True)
        db.session.refresh(finding)
        self.assertNotEqual(evidence_fingerprint(finding), before)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_rejected_same_day_run_does_not_become_the_source(self, _ai, _n):
        """Round15. The import correctly rejected the late run 100 as older,
        and then the resolver picked that same rejected run as current because
        it had arrived last. Import admissibility and provenance have to agree
        on which run is newer, or the system rejects a report and then reads its
        code."""
        from datetime import date
        from services.source_provenance import resolve_source_ref
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today())
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today(), reimport=True)
        db.session.refresh(finding)
        self.assertEqual(resolve_source_ref(finding).ref, 'b' * 40)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_canonical_source_and_fingerprint_agree_on_the_same_day_winner(self, _ai, _n):
        """Parity across all three readers of "which run is current"."""
        from datetime import date
        from services.import_service import ImportService as _Svc
        from services.source_provenance import (resolve_source_ref,
                                                authoritative_observation)
        from services.verification_service import evidence_fingerprint
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today())
        finding = self._active()[0]
        before = evidence_fingerprint(finding)
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today(), reimport=True)
        db.session.refresh(finding)

        # The import ranks 200 above 100...
        self.assertEqual(_Svc._run_ordering_key('200'), 200)
        self.assertGreater(_Svc._run_ordering_key('200'), _Svc._run_ordering_key('100'))
        # ...and so do the observation selector, the source ref and the
        # fingerprint, which is therefore unchanged by the rejected run.
        self.assertEqual(authoritative_observation(finding).build_id, '200')
        self.assertEqual(resolve_source_ref(finding).ref, 'b' * 40)
        self.assertEqual(evidence_fingerprint(finding), before)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_run_the_import_could_not_place_is_not_the_current_one(self, _ai, _n):
        """Round7 shipped this as a PREFERENCE — a run that declares a position
        was ranked above one that declares nothing. A preference is not proof.
        Tur 8 R3/R4: the resolver now refuses the whole question — a run the
        import could not place is historical evidence, and the previously
        accepted run is NOT silently promoted to current either, because the
        unplaceable run may be the newer one. Nobody is provably current."""
        from datetime import date
        from services.source_provenance import (authoritative_observation,
                                                observation_authority,
                                                resolve_source_ref)
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today())
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, scan_date=date.today(),
                     reimport=True)
        db.session.refresh(finding)
        late = max(finding.observations, key=lambda o: o.id)
        self.assertEqual(observation_authority(late), 'unknown',
                         'the import placed a run it cannot compare with a declared one')
        self.assertIsNone(authoritative_observation(finding))
        ref = resolve_source_ref(finding)
        self.assertNotEqual(ref.ref, 'a' * 40)
        self.assertFalse(ref.immutable)
        self.assertEqual(ref.historical, 'a' * 40,
                         'the unplaceable run was lost rather than kept as history')

    # -- Round16 R5: the admissibility verdict is the shared answer ----------

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_an_incomparable_run_must_not_become_the_authoritative_source(self, _ai, _n):
        """Round16 repro, and the mirror image of the round15 one. B declares no
        position, then A declares 100 on the same day. Neither can be placed
        against the other, so import refuses to let A close anything AND write
        canonical evidence (Tur 8 R3/R4) — and provenance keeps A out of the
        current-source chair: uncertainty, not preference, decides."""
        from datetime import date
        from services.source_provenance import resolve_source_ref
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today())
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today(), reimport=True)
        db.session.refresh(finding)
        ref = resolve_source_ref(finding)
        self.assertNotEqual(ref.ref, 'a' * 40,
                            'an unplaceable run became the current source by preference')
        self.assertFalse(ref.immutable,
                         'the accepted run was promoted to provable current evidence')
        self.assertEqual(ref.historical, 'a' * 40)

    def _stream_finding(self, service):
        """The finding of one isolated scan stream. Each ordering case needs its
        own stream: once ANY run in a stream declares nothing, every later run
        is incomparable with it, which would leak between cases."""
        from models.native import NativeTest
        return (db.session.query(NativeFinding).join(NativeTest)
                .filter(NativeFinding.active == True, NativeTest.service == service)
                .order_by(NativeFinding.id).first())

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_reversed_run_order_is_recorded_as_superseded(self, _ai, _n):
        """known -> known, the wrong way round. Run 400 completes, then run 300
        of the same day arrives late. The verdict is on the row, so the resolver
        does not have to work it out again."""
        from datetime import date
        from services.source_provenance import (authoritative_observation,
                                                observation_authority)
        self._import(TRIVY_REPORT_1, commit_hash='c' * 40, build_id='400',
                     scan_date=date.today(), service='rev')
        finding = self._stream_finding('rev')
        self._import(TRIVY_REPORT_1, commit_hash='d' * 40, build_id='300',
                     scan_date=date.today(), service='rev', reimport=True)
        db.session.refresh(finding)
        late = max(finding.observations, key=lambda o: o.id)
        self.assertEqual(observation_authority(late), 'superseded')
        self.assertEqual(authoritative_observation(finding).build_id, '400')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_forward_run_order_hands_over_to_the_newer_run(self, _ai, _n):
        """known -> known, in order. The later run is authoritative and becomes
        the current one; nothing about the earlier run is rewritten."""
        from datetime import date
        from services.source_provenance import (authoritative_observation,
                                                observation_authority)
        self._import(TRIVY_REPORT_1, commit_hash='c' * 40, build_id='100',
                     scan_date=date.today(), service='fwd')
        finding = self._stream_finding('fwd')
        self._import(TRIVY_REPORT_1, commit_hash='d' * 40, build_id='200',
                     scan_date=date.today(), service='fwd', reimport=True)
        db.session.refresh(finding)
        self.assertEqual([observation_authority(o)
                          for o in sorted(finding.observations, key=lambda o: o.id)],
                         ['authoritative', 'authoritative'])
        self.assertEqual(authoritative_observation(finding).build_id, '200')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_the_same_run_position_twice_is_not_a_supersession(self, _ai, _n):
        """Equal positions. Re-sending run 400 is not a claim that run 400 is
        older than itself; the rerun is admissible and speaks for the present."""
        from datetime import date
        from services.source_provenance import (authoritative_observation,
                                                observation_authority)
        self._import(TRIVY_REPORT_1, commit_hash='c' * 40, build_id='400',
                     scan_date=date.today(), service='eq')
        finding = self._stream_finding('eq')
        self._import(TRIVY_REPORT_1, commit_hash='e' * 40, build_id='400',
                     scan_date=date.today(), service='eq', reimport=True)
        db.session.refresh(finding)
        late = max(finding.observations, key=lambda o: o.id)
        self.assertEqual(observation_authority(late), 'authoritative')
        self.assertEqual(authoritative_observation(finding).commit_hash, 'e' * 40)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_unknown_then_known_certifies_nobody_current(self, _ai, _n):
        """The other direction: the undeclared run arrives second. Tur 8 R3/R4:
        the question is not which of them happens to declare something but
        whether the newest arrival can be placed at all. It cannot, so the
        newest observation is uncertain — and uncertainty is contagious: the
        accepted run may already have been superseded by it. Nobody is
        provably current, and no immutable current ref is handed out."""
        from datetime import date
        from services.source_provenance import (authoritative_observation,
                                                observation_authority,
                                                resolve_source_ref)
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, scan_date=date.today())
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, build_id='500',
                     scan_date=date.today(), reimport=True)
        db.session.refresh(finding)
        late = max(finding.observations, key=lambda o: o.id)
        self.assertEqual(observation_authority(late), 'unknown')
        self.assertIsNone(authoritative_observation(finding))
        ref = resolve_source_ref(finding)
        self.assertNotEqual(ref.ref, 'b' * 40)
        self.assertFalse(ref.immutable)
        self.assertEqual(ref.historical, 'b' * 40)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_source_fingerprint_and_canonical_evidence_agree_on_an_incomparable_run(self, _ai, _n):
        """Parity across all three readers for the unorderable case (Tur 8
        R3/R4 matrix). A run that may not be the current one must not move the
        source ref, the evidence fingerprint, or the finding's canonical
        fields — the import blocks the canonical write, and the resolver hands
        out uncertainty instead of either run's commit as current."""
        from datetime import date
        from services.source_provenance import resolve_source_ref
        from services.verification_service import evidence_fingerprint
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today())
        finding = self._active()[0]
        before_fp = evidence_fingerprint(finding)
        before_sev = finding.severity
        self._import(self._SEVERITY_BUMPED, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today(), reimport=True)
        db.session.refresh(finding)
        ref = resolve_source_ref(finding)
        self.assertNotEqual(ref.ref, 'a' * 40)
        self.assertFalse(ref.immutable)
        # The evidence base is now UNCERTAIN, not unchanged: no provable
        # current scan means no provable fingerprint (unknown freshness),
        # which can never be mistaken for fresh.
        self.assertIsNone(evidence_fingerprint(finding))
        self.assertEqual(finding.severity, before_sev,
                         'an unplaceable run overwrote canonical evidence')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_stream_that_declares_nothing_still_records_but_not_current_evidence(self, _ai, _n):
        """`unordered` records what it saw, and nothing more (Tur 8 R3/R4).
        Closing was already fail-closed; now the canonical write is blocked too,
        and the resolver hands out NO immutable current ref: an arrival whose
        position cannot be proven may be older than the accepted run, so the
        stream's current state is uncertain. Uncertainty fails closed instead
        of quietly trusting arrival order."""
        from datetime import date
        from services.source_provenance import (authoritative_observation,
                                                observation_authority,
                                                resolve_source_ref)
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, scan_date=date.today())
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today(),
                     reimport=True)
        db.session.refresh(finding)
        late = max(finding.observations, key=lambda o: o.id)
        self.assertEqual(observation_authority(late), 'unordered')
        self.assertIsNone(authoritative_observation(finding))
        ref = resolve_source_ref(finding)
        self.assertNotEqual(ref.ref, 'b' * 40)
        self.assertFalse(ref.immutable)
        self.assertEqual(ref.historical, 'b' * 40)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_an_unordered_arrival_blocks_the_destructive_auto_reversal(self, _ai, _n):
        """Tur 8 R3/R4 acceptance: the uncertainty is not cosmetic. With the
        stream's current source unproven, the REAL destructive downstream
        consumer — the AI human-decision reversal — is refused by its own
        server-side gate: the resolved ref is not the scanned commit, so the
        reversal is downgraded to manual review instead of applied."""
        from datetime import date
        from services.source_provenance import resolve_source_ref
        from services.ai_review_service import _guard_interactive_reversal

        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today())
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40, scan_date=date.today(),
                     reimport=True)
        db.session.refresh(finding)

        # A response that would otherwise overturn a human FP decision.
        from unittest.mock import MagicMock
        result = MagicMock()
        result.verdict = 'flagged'
        result.metadata = {
            'parse_mode': 'strict_json',
            'schema_valid': True,
            'assessment': 'reject_false_positive',
            'confidence': 0.99,
            'evidence_quality': 'authoritative',
            'reason_code': 'code_reviewed',
            'evidence': ['the code looks fine'],
            'missing_evidence': [],
        }
        source_ref = resolve_source_ref(finding)
        self.assertFalse(source_ref.immutable,
                         'the uncertainty contract must leave the ref unprovable')
        guarded = _guard_interactive_reversal(
            result, 'false_p', finding=finding,
            source_state={'required': True, 'retrieved': True,
                          'ref': source_ref},
        )
        self.assertEqual(guarded.verdict, 'needs_review',
                         'a destructive reversal ran on an unprovable current source')
        self.assertTrue(guarded.metadata.get('safety_blocked_reversal'))
        self.assertTrue(any('scanned commit' in blocker
                            for blocker in guarded.metadata.get('missing_evidence', [])))

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_finding_with_only_historical_observations_claims_no_current_revision(self, _ai, _n):
        """When every observation on record comes from a run that cannot speak
        for now, the honest answer is that we do not know the current revision —
        not a superseded run's commit wearing the label of the current one."""
        from datetime import date
        from services.source_provenance import authoritative_observation, resolve_source_ref
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today())
        finding = self._active()[0]
        for obs in finding.observations:
            obs.run_authority = 'superseded'
        db.session.commit()
        db.session.refresh(finding)
        self.assertIsNone(authoritative_observation(finding))
        ref = resolve_source_ref(finding)
        self.assertFalse(ref.immutable)
        self.assertEqual(ref.historical, 'b' * 40,
                         'the superseded run was lost rather than kept as history')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_observations_written_before_the_verdict_column_stay_eligible(self, _ai, _n):
        """A NULL verdict means the row predates the column. It was written
        under a contract where every observation was eligible; retroactively
        downgrading it would invent a decision nobody recorded."""
        from datetime import date
        from services.source_provenance import authoritative_observation
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today())
        finding = self._active()[0]
        for obs in finding.observations:
            obs.run_authority = None
        db.session.commit()
        db.session.refresh(finding)
        self.assertIsNotNone(authoritative_observation(finding))

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_late_older_scan_does_not_become_the_authoritative_observation(self, _ai, _n):
        from datetime import date, timedelta
        from services.source_provenance import resolve_source_ref
        self._import(TRIVY_REPORT_1, commit_hash='b' * 40, scan_date=date.today())
        finding = self._active()[0]
        self._import(TRIVY_REPORT_1, commit_hash='a' * 40,
                     scan_date=date.today() - timedelta(days=1), reimport=True)
        db.session.refresh(finding)
        self.assertEqual(resolve_source_ref(finding).ref, 'b' * 40)


class Round6ImportIdentityColumnsTestCase(unittest.TestCase):
    """Review round 5 follow-on: idempotency state belongs in columns."""

    def setUp(self):
        # This class used to build its own SQLite database per test; the reset
        # is what now gives each test the empty database it assumes.
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _import(self, **kw):
        svc = ImportService(db.session)
        kw.setdefault('product_name', 'SecApp')
        kw.setdefault('project_name', 'backend')
        kw.setdefault('environment_name', 'main')
        kw.setdefault('scan_type', 'Trivy Scan')
        return svc.import_scan(file_obj=_file(TRIVY_REPORT_1), filename='trivy.json', **kw)

    def test_a_clean_import_carries_no_diagnostics(self):
        """`diagnostics` is what a person reads to find out what was odd about an
        import. A clean one has nothing odd about it — the idempotency state that
        used to live here gave every one of them a diagnostic it did not have."""
        result = self._import(commit_hash='a' * 40, build_id='1')
        self.assertEqual(result.status, 'ok')
        self.assertIsNone(result.diagnostics)

    def test_the_idempotency_state_is_persisted_in_its_own_columns(self):
        """`artifact_hash` was assigned to the ORM object with no column behind
        it, so it never survived the flush."""
        from models.native import NativeTestImport
        result = self._import(commit_hash='a' * 40, build_id='1')
        db.session.expire_all()
        stored = db.session.get(NativeTestImport, result.id)
        self.assertTrue(stored.artifact_hash)
        self.assertTrue(stored.import_options)

    def test_a_repeat_of_the_same_artifact_is_still_one_import(self):
        first = self._import(commit_hash='a' * 40, build_id='1')
        second = self._import(commit_hash='a' * 40, build_id='1')
        self.assertEqual(first.id, second.id)

    def test_a_changed_policy_is_not_a_retry(self):
        first = self._import(commit_hash='a' * 40, build_id='1', minimum_severity='High')
        second = self._import(commit_hash='a' * 40, build_id='1', minimum_severity='Medium')
        self.assertNotEqual(first.id, second.id)

    def test_an_import_written_under_the_old_encoding_is_still_matched(self):
        """Historical rows kept their state in the diagnostics text. Dropping
        that fallback would re-run every one of their retries."""
        from models.native import NativeTestImport
        first = self._import(commit_hash='a' * 40, build_id='1')
        stored = db.session.get(NativeTestImport, first.id)
        stored.diagnostics = f"artifact_hash:{stored.artifact_hash} {stored.import_options}"
        stored.artifact_hash = None
        stored.import_options = None
        db.session.commit()

        second = self._import(commit_hash='a' * 40, build_id='1')
        self.assertEqual(first.id, second.id)

    def test_the_migration_recovers_state_from_the_old_encoding(self):
        from models.native import NativeTestImport
        from services.migration_service import _migrate_084_test_import_idempotency_columns
        first = self._import(commit_hash='a' * 40, build_id='1')
        stored = db.session.get(NativeTestImport, first.id)
        expected_hash, expected_opts = stored.artifact_hash, stored.import_options
        legacy = f"artifact_hash:{expected_hash} {expected_opts}"
        stored.diagnostics = legacy
        stored.artifact_hash = None
        stored.import_options = None
        db.session.commit()

        _migrate_084_test_import_idempotency_columns(self.app)
        db.session.expire_all()
        recovered = db.session.get(NativeTestImport, first.id)
        self.assertEqual(recovered.artifact_hash, expected_hash)
        self.assertEqual(recovered.import_options, expected_opts)
        self.assertEqual(recovered.diagnostics, legacy,
                         'historical diagnostics text was rewritten')


if __name__ == '__main__':
    unittest.main()
