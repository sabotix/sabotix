"""NOFIX-BOUNDS-01: the awaiting-fix sweep is bounded by time and by effects, not by row counts.

Owner decision 2026-10-24 (internal plan, row NOFIX-BOUNDS-01; design in
internal plan NOFIX-BOUNDS-01, review in internal plan):

  * reads end at the job's reading time (`_SWEEP_BUDGET_SECONDS`, from the job's start); a row not reached stays due;
  * rows are taken in pages (`_SWEEP_PAGE_SIZE`), round-robin across the slices, the acceptance slice first, with a
    keyset cursor;
  * at most `_NEW_ACCEPTANCE_LIMIT` new acceptances a night; then the undecided and pending pages stop and stay due,
    a check that confirms no fix leaves its row due, and the acceptance slice continues; reopens are not capped;
  * `_FAILURE_BREAKER_LIMIT` consecutive failed reads end the night without touching the rows not yet claimed;
  * the review's correctness traps: "no advisory" and "the read failed" are told apart, a passing failure (a registry
    that did not answer or answered 429, a threat-intel or advisory read that raised) is retried the next night instead
    of backing the row off or parking it as ineligible for a week; `fix_available` carries no due date;
  * the manual sweep runs the same function under the same budget; a person's ended acceptance is still held.

The clock is `_monotonic`, moved by the registry stub: each registry answer costs `self.tick` seconds.
"""
import os
import sys
import time
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog, ScheduledJobClaim, ScheduledJobRun, SystemSetting, User  # noqa: E402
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
from services import no_fix_auto_ra_service as svc  # noqa: E402
from services.advisory_evidence_service import collect_advisory_evidence as _real_collect  # noqa: E402
from services import no_fix_outcome, registry_clients  # noqa: E402
from services.job_health_service import JOB_MAX_RUNTIME_SECONDS, JobOutcome  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


def _naive_now():
    return _now().replace(tzinfo=None)


class NoFixBoundsTestCase(unittest.TestCase):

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
        pt = NativeProduct(name="Type B01")
        cls.db.session.add(pt); cls.db.session.flush()
        prod = NativeProject(name="Prod B01", prod_type_id=pt.id)
        cls.db.session.add(prod); cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env); cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan B01")
        cls.db.session.add(tool); cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test); cls.db.session.flush()
        cls.admin_user = User(id="admin_b01", name="Admin B01", email="admin-b01@test.com")
        cls.admin_user.role = "admin"
        cls.db.session.add(cls.admin_user)
        cls.db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.clock = 0.0
        self.tick = 0.0
        self.registry_calls = []
        self.registry_answer = {}          # package prefix -> RegistryCheckResult
        self.advisory_raises = False
        patches = [
            patch('services.no_fix_auto_ra_service._monotonic', new=lambda: self.clock),
            patch('services.no_fix_auto_ra_service._check_registry', new=self._registry_stub),
            patch('services.no_fix_auto_ra_service._publication_checker', new=lambda *a, **k: (lambda v: True)),
            patch('services.advisory_evidence_service.collect_advisory_evidence', side_effect=self._advisory_for),
            patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem', new=lambda *a, **k: (None, None)),
            patch('services.no_fix_auto_ra_service._probe_maven_group_for_ecosystem',
                  new=lambda *a, **k: (None, None)),
            patch('services.no_fix_auto_ra_service._get_product_contacts', new=lambda *a, **k: []),
            patch('services.no_fix_auto_ra_service.send_no_fix_reopened', new=lambda *a, **k: True),
            patch('services.no_fix_auto_ra_service.send_no_fix_retired', new=lambda *a, **k: True),
            patch('services.no_fix_auto_ra_service.send_no_fix_digest', new=lambda *a, **k: True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        registry_clients.reset_rate_limits()
        self.addCleanup(registry_clients.reset_rate_limits)

    def tearDown(self):
        self.db.session.rollback()
        for model in (NativeNote, AuditLog, NativeReviewCase, NativeNoFixAutoRA, NativeRiskAcceptanceFinding,
                      NativeRiskAcceptance, NativeFinding, ScheduledJobRun, ScheduledJobClaim):
            self.db.session.query(model).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('NO_FIX_%')).delete(synchronize_session=False)
        self.db.session.commit()

    # -- stubs ----------------------------------------------------------------------------------------------------

    def _registry_stub(self, ecosystem, package_name, current_version):
        self.registry_calls.append(package_name)
        self.clock += self.tick
        for prefix, answer in self.registry_answer.items():
            if package_name.startswith(prefix):
                return answer
        if package_name.startswith('fixed-'):
            return RegistryCheckResult(ok=True, latest_version='2.0.0')
        return RegistryCheckResult(ok=True, latest_version=None)

    def _advisory_for(self, cve, ecosystem, package_name, *args, **kwargs):
        if self.advisory_raises:
            raise RuntimeError('the advisory table could not be read')
        if package_name.startswith('undecided-'):
            return {'source': 'github_advisory_database', 'lookup_status': 'unavailable', 'package_match': None,
                    'advisory_ids': [], 'advisory_urls': [], 'affected_packages': [],
                    'machine_verified_package_mismatch': False, 'fetched_at': None}
        patched = '2.0.0' if package_name.startswith('fixed-') else None
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-b01'], 'advisory_urls': [],
            'affected_packages': [{'ecosystem': 'pip', 'name': package_name,
                                   'vulnerable_version_range': '< 2.0.0' if patched else '>= 0',
                                   'first_patched_version': patched}],
            'machine_verified_package_mismatch': False,
            'fetched_at': _now().isoformat(),
        }

    # -- builders -------------------------------------------------------------------------------------------------

    def _finding(self, package, **kwargs):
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

    def _row(self, package, status='pending', ecosystem='pypi', due=None, finding_kwargs=None, **kw):
        f = self._finding(package, **(finding_kwargs or {}))
        row = NativeNoFixAutoRA(finding_id=f.id, ecosystem=ecosystem, package_name=package, installed_version='1.0.0',
                                status=status, failure_streak=0, next_check_at=due,
                                last_checked_at=_now() - timedelta(days=30), **kw)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _held(self, package, due_days_ago=2):
        f = self._finding(package)
        ra = NativeRiskAcceptance(name=f'Awaiting-fix acceptance ({package})', proof='x', status='approved',
                                  approved_at=_now(), origin='no_fix')
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        f.risk_accepted = True
        f.active = False
        row = NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='pypi', package_name=package, installed_version='1.0.0', status='active',
            risk_acceptance_id=ra.id, outcome='confirmed_no_fix', failure_streak=0,
            last_success_at=_now() - timedelta(days=due_days_ago),
            last_checked_at=_now() - timedelta(days=due_days_ago),
            next_check_at=_now() - timedelta(days=due_days_ago))
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _fresh(self, row_id):
        self.db.session.expire_all()
        return self.db.session.get(NativeNoFixAutoRA, row_id)

    def _night(self, **kwargs):
        return svc.run_no_fix_daily_job(self.app, **kwargs)

    def _retry_window(self, row):
        """Hours from now to the row's next check."""
        return (row.next_check_at - _naive_now()).total_seconds() / 3600

    # -- the reading time -----------------------------------------------------------------------------------------

    def test_the_budget_ends_the_run_and_leaves_the_rest_due(self):
        rows = [self._row(f'nofix-{n}') for n in range(6)]
        self.tick = 1000          # each registry answer costs 1000 s of the 3600 s budget
        with patch.object(svc, '_SWEEP_PAGE_SIZE', 2):
            summary = self._night()
        self.assertEqual(summary['ended_by'], 'budget')
        self.assertEqual(summary['slices']['main']['checked'], 2)
        self.assertEqual(summary['checked'], 2)
        self.assertEqual(summary['not_checked'].get('budget_spent'), 2)   # page 2's rows: fetched, not claimed
        for row in rows[2:]:
            fresh = self._fresh(row.id)
            self.assertEqual(fresh.status, 'pending')
            self.assertIsNone(fresh.next_check_at, 'a row the night did not reach stays due')
        text = svc.summary_text(summary)
        self.assertIn('ended by the time budget', text)
        self.assertIn('main 2 pages, 4 rows, 2 checked', text)

    def test_the_budget_counts_from_the_job_start(self):
        """The catch-up page and the KEV step are inside the budget: a clock already past it reads no page."""
        row = self._row('nofix-late')
        real_retire = svc.retire_threat_intel_blocked_acceptances

        def slow_kev_step(*args, **kwargs):
            self.clock += svc._SWEEP_BUDGET_SECONDS + 1
            return real_retire(*args, **kwargs)

        with patch.object(svc, 'retire_threat_intel_blocked_acceptances', side_effect=slow_kev_step):
            summary = self._night()
        self.assertEqual(summary['ended_by'], 'budget')
        self.assertEqual(summary['selected'], 0)
        self.assertEqual(self._fresh(row.id).status, 'pending')
        self.assertEqual(self.registry_calls, [])

    def test_job_health_and_the_checking_recovery_are_consistent_with_the_budget(self):
        self.assertEqual(svc._SWEEP_BUDGET_SECONDS, 3600)
        self.assertEqual(svc._SWEEP_PAGE_SIZE, 250)
        self.assertEqual(svc._NEW_ACCEPTANCE_LIMIT, 200)
        self.assertEqual(svc._FAILURE_BREAKER_LIMIT, 20)
        self.assertEqual(svc._THREAT_INTEL_REVOKE_LIMIT, 100)
        job_max = JOB_MAX_RUNTIME_SECONDS['no_fix_auto_ra']
        # Room for the last page's requests (250 at 8 x 10 s is about 5 minutes), the digest and the legacy pass.
        self.assertGreaterEqual(job_max, svc._SWEEP_BUDGET_SECONDS + 15 * 60)
        self.assertGreaterEqual(svc._CHECKING_RECOVERY_SECONDS, job_max)
        self.assertLess(svc._TRANSIENT_RETRY_HOURS, 24)

    # -- pages, round-robin ---------------------------------------------------------------------------------------

    def test_pages_go_round_robin_acceptance_first_and_no_slice_starves(self):
        held = [self._held(f'nofix-held-{n}') for n in range(2)]
        undecided = [self._row(f'undecided-{n}', status='needs_review', outcome='unknown',
                               due=_now() - timedelta(days=9)) for n in range(2)]
        main = [self._row(f'nofix-main-{n}') for n in range(2)]
        unknown = [self._row(f'mystery-{n}', ecosystem='unknown') for n in range(2)]
        ineligible = [self._row(f'mitigated-{n}', status='ineligible', due=_now() - timedelta(days=1),
                                finding_kwargs={'mitigation': 'Upgrade to 2.0'}) for n in range(2)]
        order = []
        real_check_page, real_ineligible = svc._check_page, svc._retry_ineligible_page

        def check_page(run, ctx, name, ids, **kw):
            order.append(name)
            return real_check_page(run, ctx, name, ids, **kw)

        def ineligible_page(run, ctx, ids):
            order.append('ineligible')
            return real_ineligible(run, ctx, ids)

        self.tick = 700           # round one costs three registry answers (2100 s); round two runs out
        with patch.object(svc, '_SWEEP_PAGE_SIZE', 1), \
                patch.object(svc, '_check_page', side_effect=check_page), \
                patch.object(svc, '_retry_ineligible_page', side_effect=ineligible_page):
            summary = self._night()
        self.assertEqual(order[:5], ['acceptance', 'undecided', 'main', 'unknown', 'ineligible'])
        self.assertEqual(summary['ended_by'], 'budget')
        for name in ('acceptance', 'undecided', 'main', 'unknown', 'ineligible'):
            self.assertGreaterEqual(summary['slices'][name]['pages'], 1, name)
        self.assertEqual(self._fresh(held[0].id).status, 'active')
        self.assertTrue(undecided and main and unknown and ineligible)

    def test_the_keyset_reads_each_row_once_in_order(self):
        """A row a page could not claim stays due, and is still not read twice in one night (review trap 4)."""
        rows = [self._row(f'nofix-k{n}', due=None if n < 2 else _now() - timedelta(days=10 - n)) for n in range(7)]
        seen = []

        def recorder(session, row, dojo_service, not_claimed_sink=None, **kwargs):
            seen.append(row.id)
            not_claimed_sink.append(row.id)       # never claimed: the row stays exactly as it was, due
            return None

        with patch.object(svc, '_SWEEP_PAGE_SIZE', 2), patch.object(svc, '_perform_no_fix_check', new=recorder):
            summary = self._night()
        # NULL `next_check_at` first, then the oldest due; each row once.
        self.assertEqual(seen, [r.id for r in rows])
        self.assertEqual(summary['slices']['main']['pages'], 4)
        self.assertEqual(summary['not_checked'], {'not_claimed': 7})

    def test_next_page_is_a_keyset_after_the_cursor(self):
        rows = [self._row(f'nofix-c{n}', due=None if n == 3 else _now() - timedelta(days=n + 1)) for n in range(5)]
        filters = [NativeNoFixAutoRA.status == 'pending']
        first, cursor = svc._next_page(self.db.session, filters, svc._due_key(), None)
        self.assertEqual(first[0], rows[3].id)      # NULL sorts first
        rest = []
        while True:
            ids, cursor = svc._next_page(self.db.session, filters, svc._due_key(), cursor)
            if not ids:
                break
            rest.extend(ids)
        self.assertEqual(sorted(first + rest), sorted(r.id for r in rows))
        self.assertEqual(len(first + rest), len(set(first + rest)))

    # -- effects: the acceptance cap -----------------------------------------------------------------------------

    def test_the_acceptance_cap_stops_the_pending_pages_and_reopens_are_not_capped(self):
        held = [self._held(f'fixed-held-{n}') for n in range(4)]          # a fix is published: reopen
        pending = [self._row(f'nofix-p{n}') for n in range(4)]             # no fix: would be accepted
        with patch.object(svc, '_SWEEP_PAGE_SIZE', 2), patch.object(svc, '_NEW_ACCEPTANCE_LIMIT', 1):
            summary = self._night()
        self.assertEqual(summary['accepted'], 1)
        self.assertTrue(summary['cap_reached'])
        self.assertEqual(summary['waited_for_cap'], 1)
        self.assertEqual(summary['not_checked'].get('acceptance_cap'), 1)
        self.assertEqual(summary['reopened'], 4, 'reopens are not capped (owner Q1)')
        self.assertEqual(summary['slices']['main']['stopped'], 'cap')
        self.assertEqual(summary['slices']['main']['pages'], 1)
        self.assertEqual(summary['slices']['acceptance']['pages'], 2, 'the acceptance slice continues (owner Q2)')
        accepted = self._fresh(pending[0].id)
        self.assertEqual(accepted.status, 'active')
        for row in pending[1:]:
            fresh = self._fresh(row.id)
            self.assertEqual(fresh.status, 'pending')
            self.assertIsNone(fresh.next_check_at, 'a row that waited for the cap is due tomorrow')
            self.assertIsNone(fresh.risk_acceptance_id)
            self.assertEqual(fresh.failure_streak, 0)
        for row in held:
            self.assertEqual(self._fresh(row.id).status, 'reopened', 'every acceptance with a published fix ended')
        self.assertIn('1 waited for the cap', svc.summary_text(summary))
        self.assertIn('stopped at the acceptance cap', svc.summary_text(summary))

    def test_a_spent_cap_stops_undecided_pages_before_they_are_read(self):
        undecided = [self._row(f'undecided-{n}', status='needs_review', outcome='unknown',
                               due=_now() - timedelta(days=9)) for n in range(3)]
        with patch.object(svc, '_NEW_ACCEPTANCE_LIMIT', 0):
            summary = self._night()
        self.assertEqual(summary['slices']['undecided']['stopped'], 'cap')
        self.assertEqual(summary['slices']['undecided']['rows'], 0)
        self.assertEqual(self.registry_calls, [])
        for row in undecided:
            self.assertEqual(self._fresh(row.id).status, 'needs_review')

    # -- the breaker ----------------------------------------------------------------------------------------------

    def test_the_breaker_ends_the_night_on_failed_registry_answers_and_touches_nothing_unclaimed(self):
        self.registry_answer['nofix-'] = RegistryCheckResult(ok=False, latest_version=None, error='timeout',
                                                             error_code='timeout')
        rows = [self._row(f'nofix-b{n}') for n in range(25)]
        summary = self._night()
        self.assertEqual(summary['ended_by'], 'breaker')
        self.assertEqual(summary['checked'], 0)
        self.assertEqual(summary['not_checked'].get('breaker_open'), 25)
        for row in rows:
            fresh = self._fresh(row.id)
            self.assertEqual((fresh.status, fresh.next_check_at, fresh.failure_streak), ('pending', None, 0))
        outcome = JobOutcome()
        svc.report_job_summary(outcome, summary)
        self.assertEqual(outcome.failed, svc._FAILURE_BREAKER_LIMIT)
        self.assertEqual(outcome.status(raised=False), 'failed')
        self.assertIn('ended by the failure breaker', outcome.detail)

    def test_the_breaker_ends_the_night_on_failed_advisory_reads(self):
        self.advisory_raises = True
        rows = [self._row(f'nofix-a{n:02d}') for n in range(25)]
        summary = self._night()
        self.assertEqual(summary['ended_by'], 'breaker')
        failed = [self._fresh(r.id) for r in rows[:20]]
        for row in failed:
            self.assertEqual(row.status, 'check_failed')
            self.assertEqual(row.outcome, no_fix_outcome.CHECK_FAILED)
            self.assertEqual(row.failure_streak, 0)
            self.assertLess(self._retry_window(row), 13, 'a failed read is retried the next night')
        for row in rows[20:]:
            fresh = self._fresh(row.id)
            self.assertEqual((fresh.status, fresh.next_check_at), ('pending', None))
        self.assertEqual(summary['not_checked'].get('breaker_open'), 5)

    def test_one_success_resets_the_breaker(self):
        run = svc._SweepRun(0, True)
        for _ in range(svc._FAILURE_BREAKER_LIMIT - 1):
            run.registry_answer(True)
        run.registry_answer(False)
        for _ in range(svc._FAILURE_BREAKER_LIMIT - 1):
            run.registry_answer(True)
        self.assertIsNone(run.ended_by)
        run.registry_answer(True)
        self.assertEqual(run.ended_by, 'breaker')

    # -- the correctness traps ------------------------------------------------------------------------------------

    def test_no_advisory_and_a_failed_read_are_two_answers(self):
        from services import advisory_evidence_service as aes
        missing = _real_collect('CVE-2026-9999', 'pypi', 'not-in-the-table')   # the collector, not the stub
        self.assertEqual(missing['lookup_status'], aes.LOOKUP_NO_ADVISORY)
        self.assertEqual(missing['note'], aes.NO_LOCAL_ADVISORY_NOTE)
        with patch('services.advisory_evidence_service.feed_rows', side_effect=RuntimeError('unreadable')):
            failed = _real_collect('CVE-2026-9999', 'pypi', 'not-in-the-table')
        self.assertEqual(failed['lookup_status'], aes.LOOKUP_READ_FAILED)
        self.assertNotIn('note', failed)
        registry = RegistryCheckResult(ok=True, latest_version=None)
        common = dict(registry_result=registry, ecosystem='pypi', package_name='p', installed_version='1.0.0')
        self.assertEqual(no_fix_outcome.classify(advisory=missing, **common)[0], no_fix_outcome.UNKNOWN)
        self.assertEqual(no_fix_outcome.classify(advisory=failed, **common)[0], no_fix_outcome.CHECK_FAILED)

    def test_no_advisory_keeps_the_unknown_back_off(self):
        row = self._row('undecided-permanent')
        self._night()
        fresh = self._fresh(row.id)
        self.assertEqual((fresh.status, fresh.outcome), ('needs_review', no_fix_outcome.UNKNOWN))
        self.assertEqual(fresh.failure_streak, 1)
        self.assertGreater(self._retry_window(fresh), 6 * 24)

    def test_a_registry_timeout_or_429_is_retried_the_next_night(self):
        self.registry_answer['nofix-slow'] = RegistryCheckResult(ok=False, latest_version=None, error='t',
                                                                 error_code='timeout')
        self.registry_answer['nofix-busy'] = RegistryCheckResult(ok=False, latest_version=None, error='429',
                                                                 error_code='rate_limited')
        self.registry_answer['nofix-gone'] = RegistryCheckResult(ok=False, latest_version=None, error='404',
                                                                 error_code='not_found')
        slow, busy, gone = self._row('nofix-slow'), self._row('nofix-busy'), self._row('nofix-gone')
        held = self._held('nofix-slow-held')
        self._night()
        for row in (slow, busy):
            fresh = self._fresh(row.id)
            self.assertEqual(fresh.status, 'check_failed')
            self.assertEqual(fresh.failure_streak, 0)
            self.assertLess(self._retry_window(fresh), 13)
        # A fact about the package keeps the back-off.
        fresh = self._fresh(gone.id)
        self.assertEqual(fresh.failure_streak, 1)
        self.assertGreater(self._retry_window(fresh), 6 * 24)
        # An acceptance in force: tomorrow too, and the streak advances (the stale-evidence escalation reads it).
        fresh = self._fresh(held.id)
        self.assertEqual((fresh.status, fresh.failure_streak), ('active', 1))
        self.assertLess(self._retry_window(fresh), 13)

    def test_a_failed_threat_intel_read_is_not_a_week_of_ineligible(self):
        """Review trap 2: `intel_unavailable` on a row without an acceptance used to be `ineligible` for 7 days."""
        row = self._row('nofix-intel')
        with patch('services.threat_intel_service.auto_action_blocker', return_value='intel_unavailable'):
            self._night()
        fresh = self._fresh(row.id)
        self.assertEqual(fresh.status, 'pending')
        self.assertIn('threat-intel lookup failed', fresh.last_check_error)
        self.assertLess(self._retry_window(fresh), 13)
        self.assertEqual(fresh.failure_streak, 0)

    def test_the_ineligible_retry_releases_a_row_held_only_by_a_passing_blocker(self):
        row = self._row('nofix-was-ineligible', status='ineligible', due=_now() - timedelta(days=1),
                        skip_reason='The threat-intel lookup failed; try again later')
        with patch('services.threat_intel_service.auto_action_blocker', return_value='stale_score'):
            self._night()
        fresh = self._fresh(row.id)
        self.assertEqual(fresh.status, 'pending')
        self.assertLess(self._retry_window(fresh), 13)

    def test_a_published_fix_on_a_row_without_an_acceptance_carries_no_due_date(self):
        """Review trap 7: no slice reads `fix_available`, so it keeps no `next_check_at`."""
        row = self._row('fixed-open')
        self._night()
        fresh = self._fresh(row.id)
        self.assertEqual(fresh.status, 'fix_available')
        self.assertIsNone(fresh.next_check_at)
        # And a `fix_available` row with an old due date is not selected.
        old = self._row('fixed-old', status='fix_available', due=_now() - timedelta(days=3))
        calls = len(self.registry_calls)
        summary = self._night()
        self.assertEqual(len(self.registry_calls), calls)
        self.assertEqual(summary['selected'], 0)
        self.assertEqual(self._fresh(old.id).status, 'fix_available')

    def test_http_429_starts_a_wait_and_nothing_is_sent_during_it(self):
        response = MagicMock(status_code=429, headers={'Retry-After': '120'})
        response.raise_for_status.side_effect = __import__('requests').exceptions.HTTPError(response=response)
        with patch('requests.get', return_value=response) as get:   # the library; the module's shim waits
            first = registry_clients.check_pypi('busy-package', '1.0.0')
            second = registry_clients.check_pypi('other-package', '1.0.0')
            exists = registry_clients.pypi_version_exists('busy-package', '1.0.1')
        self.assertEqual((first.ok, first.error_code), (False, 'rate_limited'))
        self.assertEqual((second.ok, second.error_code), (False, 'rate_limited'))
        self.assertIsNone(exists, 'unproven, never "not published"')
        self.assertEqual(get.call_count, 1, 'no request goes to a host in its 429 wait')
        self.assertIn('rate_limited', svc._TRANSIENT_REGISTRY_ERRORS)
        registry_clients.reset_rate_limits()
        self.assertIsNone(registry_clients.rate_limited_host('https://pypi.org/pypi/x/json'))

    # -- guarantees kept ------------------------------------------------------------------------------------------

    def test_a_person_ended_acceptance_is_still_held_by_the_ineligible_retry(self):
        row = self._row('nofix-person', status='ineligible', due=_now() - timedelta(days=1),
                        skip_reason=svc._PERSON_ENDED_REASON)
        finding = self.db.session.get(NativeFinding, row.finding_id)
        row.retired_component_digest = svc._component_digest(finding)
        self.db.session.commit()
        self._night()
        fresh = self._fresh(row.id)
        self.assertEqual((fresh.status, fresh.skip_reason), ('ineligible', svc._PERSON_ENDED_REASON))
        self.assertIsNone(fresh.risk_acceptance_id)
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 0)

    def test_the_removed_row_limit_settings_change_nothing(self):
        from services.setting_registry import spec_for
        for key in ('NO_FIX_RECHECK_ROW_LIMIT', 'NO_FIX_UNKNOWN_RETRY_LIMIT', 'NO_FIX_INELIGIBLE_RETRY_LIMIT'):
            self.assertIsNone(spec_for(key), key)
        # A stored production value (NO_FIX_UNKNOWN_RETRY_LIMIT = 200) is read by nothing.
        self.db.session.add(SystemSetting(key='NO_FIX_UNKNOWN_RETRY_LIMIT', value='1'))
        self.db.session.add(SystemSetting(key='NO_FIX_RECHECK_ROW_LIMIT', value='1'))
        self.db.session.commit()
        rows = [self._row(f'nofix-s{n}') for n in range(3)]
        summary = self._night()
        self.assertEqual(summary['checked'], 3)
        self.assertTrue(all(self._fresh(r.id).status == 'active' for r in rows))

    def test_the_manual_sweep_runs_under_the_same_budget(self):
        row = self._row('nofix-manual')
        self.app.config['SETTINGS_SERVICE'].set('NO_FIX_AUTO_RA_ENABLED', 'true')
        calls = {'n': 0}

        def clock():
            calls['n'] += 1
            return 0.0 if calls['n'] == 1 else float(svc._SWEEP_BUDGET_SECONDS + 1)

        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_user.id)
            sess["_fresh"] = True
        with patch.object(svc, '_monotonic', new=clock):
            resp = self.client.post('/config/no-fix-auto-ra/trigger-sweep')
            self.assertEqual(resp.status_code, 302)
            run = None
            for _ in range(300):
                self.db.session.expire_all()
                run = self.db.session.query(ScheduledJobRun).filter(
                    ScheduledJobRun.job_name == 'no_fix_auto_ra', ScheduledJobRun.finished_at != None).first()  # noqa
                if run is not None:
                    break
                time.sleep(0.1)
        self.assertIsNotNone(run, 'the manual sweep did not finish')
        self.assertIn('ended by the time budget', run.info_note or '')
        self.assertEqual(self._fresh(row.id).status, 'pending')


if __name__ == '__main__':
    unittest.main()
