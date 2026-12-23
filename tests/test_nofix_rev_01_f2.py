"""NOFIX-REV-01-F2: a needs_review row without an acceptance is rechecked, shown, and handed to a person.

Pins review finding C2 (internal plan NOFIX-REV-01):
  * a due needs_review row is rechecked by the nightly job and decided like a pending one;
  * the rows have their own nightly bound, so a backlog drains over several nights and never takes a slot from a row
    that holds an acceptance;
  * the monitoring page counts them (tile, due, oldest check) and lists them;
  * a row still undecided once its back-off reaches the cap gets exactly one review case.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog, SystemSetting, User  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeNote,
    NativeProduct,
    NativeProject,
    NativeReviewCase,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services.findings_service import FindingsService  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support, sql_counter  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


def _naive_now():
    return _now().replace(tzinfo=None)


class NoFixUndecidedQueueTestCase(unittest.TestCase):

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
        pt = NativeProduct(name="Type F2")
        cls.db.session.add(pt); cls.db.session.flush()
        prod = NativeProject(name="Prod F2", prod_type_id=pt.id)
        cls.db.session.add(prod); cls.db.session.flush()
        cls.project = prod
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env); cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F2")
        cls.db.session.add(tool); cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test); cls.db.session.flush()
        cls.admin_user = User(id="admin_f2", name="Admin F2", email="admin-f2@test.com")
        cls.admin_user.role = "admin"
        cls.db.session.add(cls.admin_user)
        cls.db.session.commit()
        cls.dojo_service = FindingsService(cls.db.session)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.registry = RegistryCheckResult(ok=True, latest_version=None)
        self.registry_calls = []
        # Packages whose advisory lookup finds nothing: the check can decide nothing for them (outcome unknown).
        self.unknown_prefix = 'undecided-'
        patches = [
            patch('services.no_fix_auto_ra_service._check_registry', new=self._registry_stub),
            patch('services.no_fix_auto_ra_service._publication_checker', new=lambda *a, **k: (lambda v: True)),
            patch('services.advisory_evidence_service.collect_advisory_evidence', side_effect=self._advisory_for),
            patch('services.no_fix_auto_ra_service._get_product_contacts', new=lambda *a, **k: []),
            patch('services.no_fix_auto_ra_service.send_no_fix_reopened', new=lambda *a, **k: True),
            patch('services.no_fix_auto_ra_service.send_no_fix_digest', new=lambda *a, **k: True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _registry_stub(self, *args, **kwargs):
        self.registry_calls.append(args)
        return self.registry

    def _advisory_for(self, cve, ecosystem, package_name, *args, **kwargs):
        if package_name.startswith(self.unknown_prefix):
            return {'source': 'github_advisory_database', 'lookup_status': 'not_found', 'package_match': False,
                    'advisory_ids': [], 'advisory_urls': [], 'affected_packages': [],
                    'machine_verified_package_mismatch': False, 'fetched_at': _now().isoformat()}
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-f2'], 'advisory_urls': [],
            'affected_packages': [{'ecosystem': 'pip', 'name': package_name,
                                   'vulnerable_version_range': '>= 0', 'first_patched_version': None}],
            'machine_verified_package_mismatch': False,
            'fetched_at': _now().isoformat(),
        }

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.query(NativeNote).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.query(NativeReviewCase).delete()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('NO_FIX_%')).delete(synchronize_session=False)
        self.db.session.commit()

    # -- helpers ---------------------------------------------------------------------------------------------

    def _set_queue_settings(self, **values):
        import services.no_fix_auto_ra_service as svc
        real = svc._no_fix_queue_setting
        p = patch('services.no_fix_auto_ra_service._no_fix_queue_setting',
                  side_effect=lambda key, default=None: values[key] if key in values else real(key, default))
        p.start()
        self.addCleanup(p.stop)

    def _create_finding(self, package='test-pkg', **kwargs):
        defaults = {
            'test_id': self.test.id, 'title': f'Vulnerability in {package}', 'severity': 'High',
            'active': True, 'component_name': package, 'component_version': '1.0.0',
            'tags': ['sca'], 'mitigation': '', 'risk_level': 'high', 'cve': 'CVE-2026-0001',
            'date': date.today(),
        }
        defaults.update(kwargs)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _undecided(self, package='undecided-pkg', outcome='unknown', due_days_ago=30, **kw):
        """A finding and its needs_review tracking row, as an import-time 'advisory unavailable' leaves them."""
        f = self._create_finding(package)
        defaults = dict(finding_id=f.id, ecosystem='pypi', package_name=package, installed_version='1.0.0',
                        status='needs_review', outcome=outcome,
                        outcome_reason='no authoritative advisory evidence for this package',
                        failure_streak=0, last_checked_at=_now() - timedelta(days=due_days_ago),
                        next_check_at=_now() - timedelta(days=due_days_ago))
        defaults.update(kw)
        row = NativeNoFixAutoRA(**defaults)
        self.db.session.add(row)
        self.db.session.commit()
        return f, row

    def _active_acceptance(self, package='held-pkg', due_days_ago=20):
        f = self._create_finding(package)
        ra = NativeRiskAcceptance(name=f'Auto: No Fix Available ({package})', proof='x', status='approved',
                                  approved_at=_now(), origin='no_fix')
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        f.risk_accepted = True
        f.active = False
        row = NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='pypi', package_name=package, installed_version='1.0.0', status='active',
            risk_acceptance_id=ra.id, outcome='confirmed_no_fix', failure_streak=0,
            first_checked_at=_now() - timedelta(days=40), last_success_at=_now() - timedelta(days=due_days_ago),
            last_checked_at=_now() - timedelta(days=due_days_ago),
            next_check_at=_now() - timedelta(days=due_days_ago))
        self.db.session.add(row)
        self.db.session.commit()
        return f, row

    def _fresh(self, row_id):
        self.db.session.expire_all()
        return self.db.session.get(NativeNoFixAutoRA, row_id)

    def _cases(self, finding_id=None):
        query = self.db.session.query(NativeReviewCase).filter_by(case_type='no_fix_undecided')
        return query.all() if finding_id is None else query.filter_by(finding_id=finding_id).all()

    def _login_admin(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_user.id)
            sess["_fresh"] = True

    # -- C2: the due row is rechecked ------------------------------------------------------------------------

    def test_a_due_needs_review_row_is_rechecked_and_decided(self):
        """The reviewer's F2: the advisory arrived after the row was parked; tonight's sweep must pick it up."""
        from services.no_fix_auto_ra_service import (
            decision_input_fingerprint, revalidate_tracking_for_finding, run_no_fix_daily_job)
        f, row = self._undecided(package='test-pkg')
        row.decision_inputs = decision_input_fingerprint(self.db.session, f, row)
        self.db.session.commit()
        # A reimport with the same evidence does not re-queue it (the hook is not what fixes C2) ...
        self.assertFalse(revalidate_tracking_for_finding(self.db.session, f.id, 'review'))
        self.db.session.rollback()
        # ... the nightly job does, and the advisory now confirms no fix.
        run_no_fix_daily_job(self.app)
        row = self._fresh(row.id)
        self.assertEqual(row.status, 'active', "a due needs_review row was not rechecked")
        self.assertEqual(row.outcome, 'confirmed_no_fix')
        self.assertIsNotNone(row.risk_acceptance_id)
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

    def test_newer_release_needs_review_rows_are_rechecked_too(self):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        f, row = self._undecided(package='test-pkg', outcome='newer_release_needs_review')
        run_no_fix_daily_job(self.app)
        self.assertEqual(self._fresh(row.id).status, 'active')

    def test_a_row_that_stays_unknown_backs_off_and_is_not_asked_again_the_next_night(self):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        f, row = self._undecided()
        run_no_fix_daily_job(self.app)
        row = self._fresh(row.id)
        self.assertEqual(row.status, 'needs_review')
        self.assertEqual(row.outcome, 'unknown')
        self.assertEqual(row.failure_streak, 1)
        self.assertGreater(row.next_check_at, _naive_now() + timedelta(days=6))
        calls = len(self.registry_calls)
        self.assertGreater(calls, 0)
        run_no_fix_daily_job(self.app)
        self.assertEqual(len(self.registry_calls), calls, "the backed-off row was asked again the next night")
        self.assertEqual(self._fresh(row.id).failure_streak, 1)

    def test_a_dead_registry_moves_the_row_to_check_failed_where_the_main_queue_keeps_it(self):
        """A registry outage is the registry's problem: the row leaves needs_review, its streak counts, and it is
        asked again by the main queue's back-off (no review case for a dead registry)."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        self.registry = RegistryCheckResult(ok=False, latest_version=None, error='registry unreachable',
                                            error_code='network_error')
        f, row = self._undecided(package='test-pkg')
        run_no_fix_daily_job(self.app)
        row = self._fresh(row.id)
        self.assertEqual(row.status, 'check_failed')
        self.assertEqual(row.failure_streak, 1)
        self.assertGreater(row.next_check_at, _naive_now() + timedelta(days=6))
        self.assertEqual(self._cases(f.id), [])

    def test_a_needs_review_row_with_an_acceptance_is_not_this_queue(self):
        """The stale-evidence escalation's rows belong to a person; the nightly job must not recheck them here."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        f, row = self._active_acceptance()
        row.status = 'needs_review'
        row.outcome = 'unknown'
        self.db.session.commit()
        run_no_fix_daily_job(self.app)
        row = self._fresh(row.id)
        self.assertEqual(row.status, 'needs_review')
        self.assertEqual(self.registry_calls, [])

    def test_nothing_is_rechecked_while_new_acceptances_are_off(self):
        """A recheck can end in an acceptance, so the switch-off sweep leaves these rows alone."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        f, row = self._undecided(package='test-pkg')
        run_no_fix_daily_job(self.app, allow_new_acceptances=False)
        row = self._fresh(row.id)
        self.assertEqual(row.status, 'needs_review')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(self.registry_calls, [])

    # -- the load: paged, round-robin with the acceptances' slice (NOFIX-BOUNDS-01) -------------------------------

    def test_the_backlog_drains_in_pages_within_one_night(self):
        """NOFIX-BOUNDS-01: no nightly row cap; the undecided slice is read page after page inside the reading time."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        ids = [self._undecided(package=f'undecided-{n}')[1].id for n in range(10)]
        checked_per_night = []
        with patch('services.no_fix_auto_ra_service._SWEEP_PAGE_SIZE', 4):
            for _night in range(2):
                before = len(self.registry_calls)
                summary = run_no_fix_daily_job(self.app)
                checked_per_night.append(len(self.registry_calls) - before)
                if _night == 0:
                    self.assertEqual(summary['slices']['undecided']['pages'], 3)
                    self.assertEqual(summary['slices']['undecided']['rows'], 10)
        self.assertEqual(checked_per_night, [10, 0])
        self.assertEqual([self._fresh(i).failure_streak for i in ids], [1] * 10)

    def test_rows_with_acceptances_still_get_their_checks_while_a_backlog_waits(self):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        held = [self._active_acceptance(package=f'held-{n}', due_days_ago=10 + n)[1].id for n in range(1)]
        backlog = [self._undecided(package=f'undecided-{n}', due_days_ago=40 + n)[1].id for n in range(8)]
        with patch('services.no_fix_auto_ra_service._SWEEP_PAGE_SIZE', 3):
            summary = run_no_fix_daily_job(self.app)
        # The backlog is older and larger than the acceptance, yet the acceptance was checked in its own slice ...
        held_row = self._fresh(held[0])
        self.assertEqual(held_row.status, 'active')
        self.assertGreater(held_row.last_success_at, _naive_now() - timedelta(minutes=30))
        # ... and the backlog, in pages of 3, was read to its end the same night.
        self.assertEqual([self._fresh(i).failure_streak for i in backlog], [1] * 8)
        self.assertEqual(summary['slices']['acceptance']['rows'], 1)
        self.assertEqual(summary['slices']['undecided']['pages'], 3)

    # -- the page --------------------------------------------------------------------------------------------

    def test_the_summary_counts_the_undecided_rows(self):
        from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary
        _, due_old = self._undecided(package='undecided-a', due_days_ago=30)
        self._undecided(package='undecided-b', outcome='newer_release_needs_review', due_days_ago=5)
        self._undecided(package='undecided-c', due_days_ago=-10)  # not due for ten more days
        held, held_row = self._active_acceptance()
        held_row.status = 'needs_review'  # a person's (stale evidence), not counted
        held_row.outcome = 'unknown'
        self.db.session.commit()
        _, failed = self._undecided(package='undecided-d')
        failed.status = 'check_failed'  # another bucket
        self.db.session.commit()
        summary = get_no_fix_auto_ra_summary(self.db.session)
        undecided = summary['undecided']
        self.assertEqual(undecided['total'], 3)
        self.assertEqual(undecided['due'], 2)
        self.assertEqual(undecided['open_cases'], 0)
        self.assertEqual(undecided['oldest_checked_at'], self._fresh(due_old.id).last_checked_at)
        rows = summary['undecided_rows']
        self.assertEqual([r['package_name'] for r in rows], ['undecided-a', 'undecided-b', 'undecided-c'])
        self.assertEqual([r['outcome'] for r in rows], ['unknown', 'newer_release_needs_review', 'unknown'])

    def test_the_page_shows_the_tile_and_the_list(self):
        _, row = self._undecided(package='undecided-a', due_days_ago=30)
        self._undecided(package='undecided-b', outcome='newer_release_needs_review')
        self._login_admin()
        response = self.client.get('/config/no-fix-auto-ra')
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('data-no-fix-undecided-tile', body)
        self.assertIn('data-no-fix-undecided', body)
        self.assertIn('undecided-a', body)
        self.assertIn('undecided-b', body)
        self.assertIn('data-no-fix-undecided-due', body)
        self.assertIn('data-no-fix-undecided-oldest', body)
        self.assertIn('Awaiting a decision', body)

    def test_the_page_without_such_rows_has_a_tile_and_no_list(self):
        self._login_admin()
        body = self.client.get('/config/no-fix-auto-ra').get_data(as_text=True)
        self.assertIn('data-no-fix-undecided-tile', body)
        self.assertNotIn('id="no-fix-undecided"', body)

    def test_the_summary_costs_the_same_statements_for_three_rows_and_thirty(self):
        from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary

        def measure():
            self.db.session.rollback()
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                get_no_fix_auto_ra_summary(self.db.session)
            return len(seen)

        for n in range(3):
            self._undecided(package=f'undecided-s{n}')
        small = measure()
        for n in range(27):
            self._undecided(package=f'undecided-l{n}')
        large = measure()
        self.assertEqual(small, large, 'the summary issues more statements as the list grows')
        self.assertLessEqual(large, 19)  # F8 added two: the without-evidence aggregate and list

    # -- the review case -------------------------------------------------------------------------------------

    def test_an_unknown_row_at_the_backoff_cap_gets_no_case(self):
        """Its finding is already open and under SLA; a case would only fill the review queue (organizer, 2026-10-23)."""
        from services.no_fix_auto_ra_service import _undecided_cap_streak, run_no_fix_daily_job
        cap = _undecided_cap_streak()
        self.assertEqual(cap, 4)  # 7, 14, 28 and then the 30-day cap with the defaults
        f, row = self._undecided(failure_streak=cap - 2)
        run_no_fix_daily_job(self.app)
        row = self._fresh(row.id)
        row.next_check_at = _naive_now() - timedelta(days=1)
        self.db.session.commit()
        run_no_fix_daily_job(self.app)  # streak == cap, still unknown
        row = self._fresh(row.id)
        self.assertEqual(row.failure_streak, cap)
        self.assertEqual(row.status, 'needs_review')
        self.assertEqual(self._cases(f.id), [])

    def test_a_newer_release_row_at_the_backoff_cap_opens_one_review_case(self):
        from services.no_fix_auto_ra_service import _undecided_cap_streak, open_undecided_cases
        cap = _undecided_cap_streak()
        f, row = self._undecided(outcome='newer_release_needs_review', failure_streak=cap - 1)
        self.assertEqual(open_undecided_cases(self.db.session), 0)  # below the cap: no case
        self.assertEqual(self._cases(f.id), [])
        row.failure_streak = cap
        self.db.session.commit()
        self.assertEqual(open_undecided_cases(self.db.session), 1)
        cases = self._cases(f.id)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].source_ref, f'no_fix_undecided:{row.id}')
        self.assertTrue(cases[0].is_open)
        # Later sweeps open no second case.
        self.assertEqual(open_undecided_cases(self.db.session), 0)
        self.assertEqual(open_undecided_cases(self.db.session), 0)
        self.assertEqual(len(self._cases(f.id)), 1)

    def test_an_unknown_row_is_never_given_a_case_however_long_it_waits(self):
        from services.no_fix_auto_ra_service import open_undecided_cases
        self._undecided(package='undecided-long', outcome='unknown', failure_streak=12)
        self.assertEqual(open_undecided_cases(self.db.session), 0)
        self.assertEqual(self._cases(), [])

    def test_a_closed_case_is_not_opened_again(self):
        from services import review_case_service
        from services.no_fix_auto_ra_service import open_undecided_cases
        f, row = self._undecided(outcome='newer_release_needs_review', failure_streak=4)
        self.assertEqual(open_undecided_cases(self.db.session), 1)
        self.assertEqual(open_undecided_cases(self.db.session), 0)
        case = self._cases(f.id)[0]
        review_case_service.resolve_case(self.db.session, case.id, resolution='looked at it', commit=True)
        self.assertEqual(open_undecided_cases(self.db.session), 0)
        self.assertEqual(len(self._cases(f.id)), 1)

    def test_cases_are_opened_a_bounded_number_a_night(self):
        from services.no_fix_auto_ra_service import open_undecided_cases
        for n in range(5):
            self._undecided(package=f'undecided-{n}', outcome='newer_release_needs_review', failure_streak=4)
        with patch('services.no_fix_auto_ra_service._UNDECIDED_CASE_LIMIT', 2):
            self.assertEqual(open_undecided_cases(self.db.session), 2)
            self.assertEqual(open_undecided_cases(self.db.session), 2)
            self.assertEqual(open_undecided_cases(self.db.session), 1)
            self.assertEqual(open_undecided_cases(self.db.session), 0)
        self.assertEqual(len(self._cases()), 5)

    def test_a_row_below_the_cap_or_with_an_acceptance_gets_no_case(self):
        from services.no_fix_auto_ra_service import open_undecided_cases
        self._undecided(package='undecided-low', outcome='newer_release_needs_review', failure_streak=3)
        held, held_row = self._active_acceptance()
        held_row.status = 'needs_review'
        held_row.outcome = 'newer_release_needs_review'
        held_row.failure_streak = 9
        self.db.session.commit()
        self.assertEqual(open_undecided_cases(self.db.session), 0)
        self.assertEqual(self._cases(), [])

    def test_a_row_settled_later_closes_its_case(self):
        from services.no_fix_auto_ra_service import open_undecided_cases, run_no_fix_daily_job
        f, row = self._undecided(package='test-pkg', outcome='newer_release_needs_review', failure_streak=4)
        self.assertEqual(open_undecided_cases(self.db.session), 1)
        self.assertTrue(self._cases(f.id)[0].is_open)
        run_no_fix_daily_job(self.app)  # the advisory is there tonight: confirmed no fix
        self.assertEqual(self._fresh(row.id).status, 'active')
        cases = self._cases(f.id)
        self.assertEqual(len(cases), 1)
        self.assertFalse(cases[0].is_open)


if __name__ == '__main__':
    unittest.main()
