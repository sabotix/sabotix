"""NOFIX-REV-01-F14: the main nightly slice checks only rows the loop will check.

Production (read-only, 2026-10-24): the main recheck slice (`NO_FIX_RECHECK_ROW_LIMIT`, 1000, ordered
`next_check_at ASC NULLS FIRST`) was filled every night by `pending` rows with `ecosystem='unknown'`, which the loop then
dropped, so 12,106 pending rows with a known ecosystem had never been checked since 2026-08-26. Unknown rows belong to the
unknown-ecosystem retry (`NO_FIX_UNKNOWN_RETRY_LIMIT`). Only WHO is checked changes here, never what a check decides:
`_perform_no_fix_check` is replaced by a recorder, so these tests measure the selection and the accounting alone.

NOFIX-BOUNDS-01 (0.8.27): the row caps are gone; every slice is read in pages of `_SWEEP_PAGE_SIZE` inside the job's
reading time, so the unknown-ecosystem retry takes every due row in one night when the time allows.
"""
import logging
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
from services.job_health_service import JobOutcome  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support  # noqa: E402

UNKNOWN = 1500
KNOWN = 50
EXTRA = 10


def _now():
    return datetime.now(timezone.utc)


class NoFixMainSliceTestCase(unittest.TestCase):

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
        pt = NativeProduct(name="Type F14")
        cls.db.session.add(pt)
        cls.db.session.flush()
        prod = NativeProject(name="Prod F14", prod_type_id=pt.id)
        cls.db.session.add(prod)
        cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env)
        cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F14")
        cls.db.session.add(tool)
        cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.flush()
        findings = [NativeFinding(
            test_id=cls.test.id, title=f'Vulnerability in pkg-{i}', severity='High', active=True,
            component_name=f'pkg-{i}', component_version='1.0.0', tags=['sca'], mitigation='', risk_level='high',
            cve='CVE-2026-0001', date=date.today()) for i in range(UNKNOWN + KNOWN + EXTRA)]
        cls.db.session.add_all(findings)
        cls.db.session.commit()
        cls.finding_ids = [f.id for f in findings]

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.checked = []
        self.not_claimed = set()
        patches = [
            patch('services.no_fix_auto_ra_service._perform_no_fix_check', new=self._record),
            patch('services.no_fix_auto_ra_service._run_registry_check_values',
                  new=lambda *a, **k: RegistryCheckResult(ok=True, latest_version=None)),
            # The unknown-ecosystem retry probes the registries: none answers.
            patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem', new=lambda *a, **k: (None, None)),
            patch('services.no_fix_auto_ra_service._probe_maven_group_for_ecosystem',
                  new=lambda *a, **k: (None, None)),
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

    def _record(self, session, row, dojo_service, not_claimed_sink=None, **kwargs):
        """What a check does to the schedule, nothing else: the row is stamped checked and rescheduled."""
        if row.id in self.not_claimed:
            not_claimed_sink.append(row.id)
            return None
        self.checked.append(row.id)
        row.last_checked_at = _now()
        row.next_check_at = _now() + timedelta(days=1)
        session.commit()
        return None

    # -- builders -----------------------------------------------------------------------------------------------

    def _rows(self, start, count, ecosystem, base_offset=0, **kw):
        """Never-checked pending rows (next_check_at NULL); `last_checked_at` rises with the index."""
        rows = [NativeNoFixAutoRA(
            finding_id=self.finding_ids[start + i], ecosystem=ecosystem, package_name=f'pkg-{start + i}',
            installed_version='1.0.0', status='pending',
            last_checked_at=self.base + timedelta(seconds=base_offset + i), next_check_at=None, **kw)
            for i in range(count)]
        self.db.session.add_all(rows)
        self.db.session.commit()
        return rows

    def _production_shape(self):
        """1,500 unknown-ecosystem rows that sort AHEAD of 50 known ones (older `last_checked_at`)."""
        unknown = self._rows(0, UNKNOWN, 'unknown')
        known = self._rows(UNKNOWN, KNOWN, 'pypi', base_offset=UNKNOWN + 10)
        return [r.id for r in unknown], [r.id for r in known]

    def _night(self, allow_new_acceptances=True):
        self.checked = []
        return svc.run_no_fix_daily_job(self.app, allow_new_acceptances=allow_new_acceptances)

    # -- tests ----------------------------------------------------------------------------------------------------

    def test_f14_known_ecosystem_rows_are_checked_the_first_night(self):
        unknown_ids, known_ids = self._production_shape()
        self._night()
        # Before the fix the 1,000 oldest NULL rows were all unknown-ecosystem rows and none of the 50 was reached.
        self.assertEqual(sorted(self.checked), sorted(known_ids))
        self.assertEqual(len(self.checked), len(set(self.checked)), 'a row was checked twice in one night')

    def test_f14_unknown_rows_go_only_to_the_unknown_slice(self):
        unknown_ids, known_ids = self._production_shape()
        limit = UNKNOWN  # NOFIX-BOUNDS-01: no row cap; all 1,500 due rows, in pages of 250
        summary = self._night()
        self.assertTrue(set(self.checked).isdisjoint(unknown_ids))
        self.db.session.expire_all()
        touched = [r.id for r in self.db.session.query(NativeNoFixAutoRA).filter(
            NativeNoFixAutoRA.ecosystem == 'unknown', NativeNoFixAutoRA.next_check_at != None)]  # noqa: E711
        # Every unknown row was retried (its ecosystem is still unresolved: rescheduled with the unknown back-off).
        self.assertEqual(len(touched), limit)
        self.assertEqual(sorted(touched), sorted(unknown_ids[:limit]))
        self.assertEqual(summary['unknown_retried'], limit)

    def test_f14_no_selected_row_is_silently_dropped(self):
        unknown_ids, known_ids = self._production_shape()
        limit = UNKNOWN
        summary = self._night()
        # Everything the night selected was checked or handled by the unknown-ecosystem retry: nothing is left over.
        self.assertEqual(summary['selected'], KNOWN + limit)
        self.assertEqual(summary['checked'], KNOWN)
        self.assertEqual(summary['unknown_retried'], limit)
        self.assertEqual(summary['not_checked'], {})

    def test_f14_main_slice_drains_in_order_and_unknown_rows_take_no_slot(self):
        """Known rows are taken page after page, oldest first; unknown rows never take a slot in the main slice."""
        unknown = self._rows(0, 60, 'unknown')
        known = self._rows(60, 35, 'pypi', base_offset=100)
        known_ids = [r.id for r in known]
        with patch.object(svc, '_SWEEP_PAGE_SIZE', 10):
            summary = self._night()
            first = list(self.checked)
            second = self._night()
        self.assertEqual(first, known_ids)
        self.assertEqual(summary['slices']['main']['pages'], 4)
        self.assertEqual(summary['slices']['main']['rows'], 35)
        self.assertEqual(summary['slices']['unknown']['rows'], 60)
        self.assertEqual(self.checked, [])
        self.assertTrue(second is not None and unknown)

    def test_f14_a_selected_row_that_is_not_checked_is_logged_and_counted(self):
        unknown_ids, known_ids = self._production_shape()
        # An acceptance in force on a row whose ecosystem is still unknown: the acceptance slice selects it and the
        # loop cannot check it against a registry. It must be named, not dropped.
        finding_id = self.finding_ids[UNKNOWN + KNOWN]
        ra = NativeRiskAcceptance(name='Auto: No Fix Available (pkg)', proof='x', status='approved',
                                  approved_at=_now(), origin='no_fix')
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding_id))
        held = NativeNoFixAutoRA(
            finding_id=finding_id, ecosystem='unknown', package_name='pkg-held', installed_version='1.0.0',
            status='active', risk_acceptance_id=ra.id, outcome='unknown', failure_streak=1,
            last_checked_at=_now() - timedelta(days=40), next_check_at=_now() - timedelta(days=1))
        self.db.session.add(held)
        self.db.session.commit()
        # And a known row another worker holds.
        self.not_claimed.add(known_ids[0])
        with self.assertLogs(svc.logger, level=logging.WARNING) as logs:
            summary = self._night()
        self.assertEqual(summary['not_checked'], {'ecosystem_unknown': 1, 'not_claimed': 1})
        self.assertEqual(summary['checked'], KNOWN - 1)
        text = '\n'.join(logs.output)
        self.assertIn(str(held.id), text)
        self.assertIn('its ecosystem is still unknown', text)
        self.assertIn('another worker holds the row', text)
        self.assertNotIn(held.id, self.checked)

    def test_f14_the_summary_reaches_job_health(self):
        self._production_shape()
        summary = self._night()
        outcome = JobOutcome()
        svc.report_job_summary(outcome, summary)
        self.assertTrue(outcome.reported)
        self.assertEqual(outcome.succeeded, KNOWN)
        self.assertEqual(outcome.skipped, 0)
        self.assertIn(f'{KNOWN} checked', outcome.detail)
        self.assertIn('0 selected and not checked', outcome.detail)
        # A job that returned early has nothing to report.
        quiet = JobOutcome()
        svc.report_job_summary(quiet, None)
        self.assertFalse(quiet.reported)


if __name__ == '__main__':
    unittest.main()
