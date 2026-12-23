"""NOFIX-REV-01-F6 and F10: the nightly claim, the manual sweep, the digest and due counts, the no-version guard.

F6 (review C7): the nightly job claims its day through `job_claim_service.claim_date` (two workers, one run), the manual
sweep claims the same slot with `utc_today()` (the UTC date, never the host's local one) and its audit row names the
person (`human_actor`). F10 (review C9): the digest counts a `check_failed` row that became an acceptance, "No-fix
rechecks due" counts due rows only, and the `'-'` placeholder version never reaches a registry client.
"""
import os
import sys
import threading
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog, ScheduledJobClaim, User  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeNote,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services.findings_service import FindingsService  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support  # noqa: E402

JOB = 'no_fix_auto_ra'


def _now():
    return datetime.now(timezone.utc)


def _clock(year, month, day, hour, minute):
    """A replacement for `job_claim_service.utc_now`: the scheduled jobs' clock."""
    return lambda: datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


class NoFixClaimAndCountsTestCase(unittest.TestCase):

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
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db as _db
        cls.db = _db
        pt = NativeProduct(name="Type F6")
        cls.db.session.add(pt)
        cls.db.session.flush()
        prod = NativeProject(name="Prod F6", prod_type_id=pt.id)
        cls.db.session.add(prod)
        cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env)
        cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F6")
        cls.db.session.add(tool)
        cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.flush()
        admin = User(id="admin_f6", name="Admin F6", email="admin-f6@test.com")
        admin.role = "admin"
        cls.db.session.add(admin)
        cls.db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.registry = RegistryCheckResult(ok=True, latest_version=None)
        self.registry_calls = MagicMock()
        patches = [
            patch('services.no_fix_auto_ra_service._check_registry', new=self._registry_answer),
            patch('services.no_fix_auto_ra_service._publication_checker', new=lambda *a, **k: (lambda v: True)),
            patch('services.advisory_evidence_service.collect_advisory_evidence', side_effect=self._advisory_for),
            patch('services.no_fix_auto_ra_service._get_product_contacts', new=lambda *a, **k: []),
            patch('services.no_fix_auto_ra_service.send_no_fix_reopened', new=lambda *a, **k: True),
            patch('services.no_fix_auto_ra_service.send_no_fix_digest', new=lambda *a, **k: True),
            # No network: a probe finds nothing, so a row keeps the ecosystem it already carries.
            patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem', new=lambda *a, **k: (None, None)),
            patch('services.no_fix_auto_ra_service._probe_maven_group_for_ecosystem',
                  new=lambda *a, **k: (None, None)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _registry_answer(self, *args, **kwargs):
        self.registry_calls(*args)
        return self.registry

    def _advisory_for(self, cve, ecosystem, package_name, *args, **kwargs):
        github_ecosystem = {'pypi': 'pip', 'npm': 'npm', 'maven': 'maven', 'nuget': 'nuget'}
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-f6'], 'advisory_urls': [],
            'affected_packages': [{
                'ecosystem': github_ecosystem.get(ecosystem, ecosystem),
                'name': package_name,
                'vulnerable_version_range': '>= 0',
                'first_patched_version': None,
            }],
            'machine_verified_package_mismatch': False,
            'fetched_at': _now().isoformat(),
        }

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.query(ScheduledJobClaim).filter_by(job_name=JOB).delete()
        self.db.session.query(NativeNote).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        from models.native import NativeRiskAcceptanceRevision
        self.db.session.query(NativeRiskAcceptanceRevision).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.commit()

    # -- builders -----------------------------------------------------------------------------------------------

    def _create_finding(self, **kwargs):
        defaults = {
            'test_id': self.test.id, 'title': 'Vulnerability in test-pkg', 'severity': 'High',
            'active': True, 'component_name': 'test-pkg', 'component_version': '1.0.0',
            'tags': ['sca'], 'mitigation': '', 'risk_level': 'high', 'cve': 'CVE-2026-0001',
            'date': date.today(),
        }
        defaults.update(kwargs)
        finding = NativeFinding(**defaults)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _tracking(self, finding, **kw):
        defaults = dict(finding_id=finding.id, ecosystem='pypi', package_name=finding.component_name,
                        installed_version=finding.component_version, status='pending', last_checked_at=_now())
        defaults.update(kw)
        row = NativeNoFixAutoRA(**defaults)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _night(self):
        """One run of the nightly job; every row is due."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        self.db.session.query(NativeNoFixAutoRA).update({'next_check_at': _now() - timedelta(days=1)})
        self.db.session.commit()
        run_no_fix_daily_job(self.app)
        self.db.session.expire_all()

    def _claim_row(self):
        self.db.session.expire_all()
        return self.db.session.get(ScheduledJobClaim, JOB)

    # -- F6: the nightly claim ----------------------------------------------------------------------------------

    def _run_chain_step(self, runs):
        from services.intel_chain_service import run_no_fix_auto_ra
        with patch('services.intel_chain_service.no_fix_enabled', return_value=True), \
                patch('services.no_fix_auto_ra_service.run_no_fix_daily_job',
                      side_effect=lambda *a, **k: runs.append(1)):
            run_no_fix_auto_ra(self.app)

    def test_f6_two_workers_one_run(self):
        """Two workers reach the nightly step at the same moment: the claim lets one of them run the sweep."""
        from services.intel_chain_service import run_no_fix_auto_ra
        app = self.app
        barrier = threading.Barrier(2)
        runs = []
        errors = []

        def worker():
            try:
                with app.app_context():
                    barrier.wait(timeout=10)
                    run_no_fix_auto_ra(app)
            except Exception as exc:  # reported by the assertion below
                errors.append(repr(exc))

        with patch('services.job_claim_service.utc_now', new=_clock(2024, 3, 5, 2, 15)), \
                patch('services.intel_chain_service.no_fix_enabled', return_value=True), \
                patch('services.no_fix_auto_ra_service.run_no_fix_daily_job',
                      side_effect=lambda *a, **k: runs.append(1)):
            threads = [threading.Thread(target=worker) for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=60)
        self.assertEqual(errors, [])
        self.assertEqual(len(runs), 1, 'two workers must run the nightly sweep once')
        self.assertEqual(self._claim_row().last_run_date, date(2024, 3, 5))

        # Later the same UTC day: still refused. The next UTC day is a new slot.
        with patch('services.job_claim_service.utc_now', new=_clock(2024, 3, 5, 9, 0)):
            self._run_chain_step(runs)
        self.assertEqual(len(runs), 1)
        with patch('services.job_claim_service.utc_now', new=_clock(2024, 3, 6, 2, 15)):
            self._run_chain_step(runs)
        self.assertEqual(len(runs), 2)

    def test_f6_the_claim_row_production_already_holds_still_blocks_the_deploy_day(self):
        """The hand-written claim wrote `last_run_date` only, so production's row has `updated_at` NULL or old. The
        shared claim reads the same row and the same column, so a row claimed today refuses a second run today."""
        from services.job_claim_service import claim_date
        today = date(2024, 3, 5)
        self.db.session.add(ScheduledJobClaim(job_name=JOB, last_run_date=today, updated_at=None))
        self.db.session.commit()
        self.assertFalse(claim_date(self.db.session, JOB, today))
        self.assertTrue(claim_date(self.db.session, JOB, today + timedelta(days=1)))
        self.assertFalse(claim_date(self.db.session, JOB, today + timedelta(days=1)))

    # -- F6: the manual sweep -----------------------------------------------------------------------------------

    def _post_sweep(self):
        """POST the manual sweep as the admin; True when it started the sweep."""
        started = threading.Event()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = "admin_f6"
            sess["_fresh"] = True
        with patch('services.settings_service.SettingsService.get', return_value='true'), \
                patch('services.no_fix_auto_ra_service.run_no_fix_daily_job',
                      side_effect=lambda *a, **k: started.set()):
            resp = client.post('/config/no-fix-auto-ra/trigger-sweep')
            ran = started.wait(timeout=3)
        self.assertEqual(resp.status_code, 302)
        return ran

    def test_f6_the_manual_sweep_claims_the_utc_date_not_the_local_one(self):
        # 20:30 UTC on a past day: the host's own date can never be that day, so a claim by `date.today()` fails here.
        with patch('services.job_claim_service.utc_now', new=_clock(2024, 3, 5, 20, 30)):
            self.assertTrue(self._post_sweep())
            self.assertEqual(self._claim_row().last_run_date, date(2024, 3, 5))
            # The nightly chain on the same UTC day finds the slot taken.
            runs = []
            self._run_chain_step(runs)
            self.assertEqual(runs, [])
            # A second manual sweep the same day is refused, and starts nothing.
            self.assertFalse(self._post_sweep())
        # 01:30 local (UTC+3) on the 6th is still the 5th in UTC: the manual sweep cannot take the 6th's nightly slot.
        with patch('services.job_claim_service.utc_now', new=_clock(2024, 3, 5, 22, 30)):
            self.assertFalse(self._post_sweep())
        self.assertEqual(self._claim_row().last_run_date, date(2024, 3, 5))
        with patch('services.job_claim_service.utc_now', new=_clock(2024, 3, 6, 2, 15)):
            runs = []
            self._run_chain_step(runs)
        self.assertEqual(runs, [1], "the 6th's nightly run still has its slot")

    def test_f6_the_manual_sweep_audit_row_names_the_person(self):
        with patch('services.job_claim_service.utc_now', new=_clock(2024, 3, 7, 10, 0)):
            self.assertTrue(self._post_sweep())
        rows = self.db.session.query(AuditLog).filter_by(action='no_fix_auto_ra_manual_sweep').all()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.actor_type, row.user_id, row.user_email, row.user_role, row.target_id),
                         ('human', 'admin_f6', 'admin-f6@test.com', 'admin', JOB))
        self.assertNotIn('admin-f6@test.com', row.detail or '')

    # -- F10: the digest ----------------------------------------------------------------------------------------

    def test_f10_the_digest_counts_a_check_failed_row_that_became_an_acceptance(self):
        digest = MagicMock(return_value=True)
        failed = self._create_finding(title='was check_failed', cve='CVE-2026-0101', component_name='pkg-failed')
        pending = self._create_finding(title='was pending', cve='CVE-2026-0102', component_name='pkg-pending')
        self._tracking(failed, status='check_failed', last_check_error='registry was unreachable', failure_streak=1)
        self._tracking(pending, status='pending')
        with patch('services.no_fix_auto_ra_service._get_product_contacts', new=lambda *a, **k: [object()]), \
                patch('services.no_fix_auto_ra_service.send_no_fix_digest', new=digest):
            self._night()
        rows = {r.finding_id: r.status for r in self.db.session.query(NativeNoFixAutoRA).all()}
        self.assertEqual(rows, {failed.id: 'active', pending.id: 'active'})
        digest.assert_called_once()
        accepted = digest.call_args.args[3]
        self.assertEqual(sorted(item['finding_id'] for item in accepted), sorted([failed.id, pending.id]))

    # -- F10: the due count -------------------------------------------------------------------------------------

    def test_f10_rechecks_due_counts_due_rows_not_newer_release_rows(self):
        never = self._create_finding(title='never checked', cve='CVE-2026-0201', component_name='a')
        overdue = self._create_finding(title='overdue', cve='CVE-2026-0202', component_name='b')
        later = self._create_finding(title='checked, newer release exists', cve='CVE-2026-0203', component_name='c')
        later_plain = self._create_finding(title='checked, later', cve='CVE-2026-0204', component_name='d')
        reopened = self._create_finding(title='reopened', cve='CVE-2026-0205', component_name='e')
        future = _now() + timedelta(days=3)
        self._tracking(never, status='active', next_check_at=None)
        self._tracking(overdue, status='active', next_check_at=_now() - timedelta(hours=1))
        self._tracking(later, status='active', next_check_at=future, outcome='newer_release_needs_review')
        self._tracking(later_plain, status='active', next_check_at=future, outcome='confirmed_no_fix')
        self._tracking(reopened, status='reopened', next_check_at=None)
        metrics = FindingsService(self.db.session).get_governance_metrics(product_ids=None)
        self.assertEqual(metrics['no_fix_recheck_due'], 2)

    # -- F10: the '-' placeholder -------------------------------------------------------------------------------

    def test_f10_the_placeholder_version_never_reaches_a_registry_client(self):
        from services import no_fix_auto_ra_service as svc
        for value in ('-', ' - ', '', None):
            self.assertFalse(svc.has_real_version(value), repr(value))
        self.assertTrue(svc.has_real_version('1.0.0'))

        targets = [MagicMock()]
        with patch('services.package_registry_service.check_registry_targets') as customer, \
                patch('services.feed_version_source.check') as feed:
            for label, kwargs in (('public', {'targets': []}), ('customer', {'targets': targets}),
                                  ('feed', {'targets': [], 'feed': True})):
                with self.subTest(label):
                    result = svc._run_registry_check_values('pypi', 'pkg', '-', **kwargs)
                    self.assertFalse(result.ok)
                    self.assertEqual(result.error_code, 'no_version')
            customer.assert_not_called()
            feed.assert_not_called()
        self.registry_calls.assert_not_called()

        # A real version still goes to the client.
        svc._run_registry_check_values('pypi', 'pkg', '1.0.0', [])
        self.registry_calls.assert_called_once()

    def test_f10_a_row_with_the_placeholder_version_is_never_looked_up_in_the_nightly_job(self):
        finding = self._create_finding(component_version='', title='no version recorded')
        row = self._tracking(finding, status='pending', installed_version='-')
        self._night()
        self.registry_calls.assert_not_called()
        self.db.session.refresh(row)
        self.assertNotEqual(row.status, 'active')
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 0)


if __name__ == '__main__':
    unittest.main()
