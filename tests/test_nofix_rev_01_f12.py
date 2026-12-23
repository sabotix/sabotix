"""NOFIX-REV-01-F12: rows that hold an acceptance in force are rechecked in their own slice, first.

NOFIX-BOUNDS-01 (0.8.27) replaced the row caps with pages round-robin across the slices inside a reading-time budget;
the tests below that measured a cap now measure the page order.

Production (read-only, 2026-10-23): 29,235 `pending` rows had `next_check_at` NULL, the nightly recheck orders
`next_check_at ASC NULLS FIRST` with a limit of `NO_FIX_RECHECK_ROW_LIMIT` (1000), so the 264 `active` rows holding an
approved acceptance (due since 2026-09-19) were not reached for five weeks. Only WHO is checked changes here, never what
a check decides: `_perform_no_fix_check` is replaced by a recorder, so these tests measure the selection alone.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services import no_fix_auto_ra_service as svc  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support  # noqa: E402

PENDING = 2000


def _now():
    return datetime.now(timezone.utc)


class NoFixAcceptanceSliceTestCase(unittest.TestCase):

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
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db as _db
        cls.db = _db
        pt = NativeProduct(name="Type F12")
        cls.db.session.add(pt)
        cls.db.session.flush()
        prod = NativeProject(name="Prod F12", prod_type_id=pt.id)
        cls.db.session.add(prod)
        cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env)
        cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F12")
        cls.db.session.add(tool)
        cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.flush()
        findings = [NativeFinding(
            test_id=cls.test.id, title=f'Vulnerability in pkg-{i}', severity='High', active=True,
            component_name=f'pkg-{i}', component_version='1.0.0', tags=['sca'], mitigation='', risk_level='high',
            cve='CVE-2026-0001', date=date.today()) for i in range(PENDING + 8)]
        cls.db.session.add_all(findings)
        cls.db.session.commit()
        cls.finding_ids = [f.id for f in findings]

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.checked = []
        patches = [
            patch('services.no_fix_auto_ra_service._perform_no_fix_check', new=self._record),
            patch('services.no_fix_auto_ra_service._run_registry_check_values',
                  new=lambda *a, **k: RegistryCheckResult(ok=True, latest_version=None)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.base = _now() - timedelta(days=3)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.commit()

    def _record(self, session, row, dojo_service, **kwargs):
        self.checked.append(row.id)
        return None

    # -- builders -----------------------------------------------------------------------------------------------

    def _pending_rows(self, n=PENDING):
        """Never-checked pending rows (next_check_at NULL), oldest `last_checked_at` first by index."""
        rows = [NativeNoFixAutoRA(
            finding_id=self.finding_ids[i], ecosystem='pypi', package_name=f'pkg-{i}', installed_version='1.0.0',
            status='pending', last_checked_at=self.base + timedelta(seconds=i), next_check_at=None)
            for i in range(n)]
        self.db.session.add_all(rows)
        self.db.session.commit()
        return rows

    def _acceptance_rows(self, n, next_check_at=None, status='active', offset=PENDING):
        rows = []
        for i in range(n):
            finding_id = self.finding_ids[offset + i]
            ra = NativeRiskAcceptance(name=f'Auto: No Fix Available (pkg-{offset + i})', proof='x',
                                      status='approved', approved_at=_now(), origin='no_fix')
            self.db.session.add(ra)
            self.db.session.flush()
            self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding_id))
            when = next_check_at if next_check_at is not None else _now() - timedelta(days=30) + timedelta(minutes=i)
            rows.append(NativeNoFixAutoRA(
                finding_id=finding_id, ecosystem='pypi', package_name=f'pkg-{offset + i}', installed_version='1.0.0',
                status=status, risk_acceptance_id=ra.id, outcome='unknown', failure_streak=1,
                last_checked_at=_now() - timedelta(days=40), next_check_at=when))
        self.db.session.add_all(rows)
        self.db.session.commit()
        return rows

    def _night(self, allow_new_acceptances=True):
        self.checked = []
        svc.run_no_fix_daily_job(self.app, allow_new_acceptances=allow_new_acceptances)
        return list(self.checked)

    # -- tests ----------------------------------------------------------------------------------------------------

    def test_f12_acceptance_rows_are_checked_while_null_pending_rows_wait(self):
        pending = self._pending_rows()
        held = self._acceptance_rows(3)
        checked = self._night()
        held_ids = [r.id for r in held]
        # Before the fix the 2,000 NULL rows filled the main slice and none of the acceptances was reached.
        self.assertEqual(sorted(set(held_ids) & set(checked)), sorted(held_ids))
        # They go first, oldest due first.
        self.assertEqual(checked[:3], held_ids)
        self.assertEqual(len(checked), len(set(checked)), 'a row was checked twice in one night')
        self.assertTrue(pending)

    def test_f12_main_slice_follows_the_acceptance_slice_in_order(self):
        """NOFIX-BOUNDS-01: no row cap any more. The acceptance page goes first, then the main slice's pages in their
        order (`next_check_at`, id), and with no reading-time limit reached the whole backlog is taken in one night."""
        pending = self._pending_rows()
        held = self._acceptance_rows(3)
        checked = self._night()
        self.assertEqual(checked, [r.id for r in held] + [r.id for r in pending])

    def test_f12_main_slice_is_what_it_was_without_acceptance_rows(self):
        pending = self._pending_rows()
        checked = self._night()
        self.assertEqual(checked, [r.id for r in pending])

    def test_f12_pages_alternate_and_the_acceptance_slice_never_waits(self):
        """NOFIX-BOUNDS-01: one page from each slice a round, the acceptance slice first: a long acceptance slice and a
        long main slice share the night instead of one of them taking it."""
        pending = self._pending_rows(6)
        held = self._acceptance_rows(5, offset=6)
        h, p = [r.id for r in held], [r.id for r in pending]
        with patch.object(svc, '_SWEEP_PAGE_SIZE', 2):
            checked = self._night()
        self.assertEqual(checked, h[0:2] + p[0:2] + h[2:4] + p[2:4] + h[4:5] + p[4:6])

    def test_f12_only_due_rows_that_hold_an_acceptance_in_force(self):
        self._pending_rows()
        not_due = self._acceptance_rows(1, next_check_at=_now() + timedelta(days=5), offset=PENDING)
        escalated = self._acceptance_rows(1, status='needs_review', offset=PENDING + 1)
        due = self._acceptance_rows(1, offset=PENDING + 2)
        checked = self._night()
        self.assertIn(due[0].id, checked)
        self.assertNotIn(not_due[0].id, checked)
        self.assertNotIn(escalated[0].id, checked)

    def test_f12_acceptance_rows_are_checked_with_new_acceptances_switched_off(self):
        self._pending_rows(10)
        held = self._acceptance_rows(2)
        checked = self._night(allow_new_acceptances=False)
        self.assertEqual(checked, [r.id for r in held])


if __name__ == '__main__':
    unittest.main()
