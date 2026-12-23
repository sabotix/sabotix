"""NOFIX-IMPORT-01 (0.8.27): an import queues its findings for the awaiting-fix sweep and checks none of them.

Until 0.8.27 `trigger_no_fix_check` checked every new row of an import in a daemon thread of the web worker, with
none of the night's bounds (NOFIX-BOUNDS-01: reading time, pages, the 200-acceptance cap, the failure breaker, the
transient retry) and outside the night's digest. Now the import only writes tracking rows, `pending` and due (NULL
`next_check_at`, so first in their slice), or `ineligible` with the reason; the nightly sweep (and the manual sweep,
the same function) checks them under its bounds, through the one claim. Plan: internal plan.

The clock is `_monotonic`, moved by the registry stub: each registry answer costs `self.tick` seconds.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog, ScheduledJobClaim, ScheduledJobRun, SystemSetting  # noqa: E402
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
from services import registry_clients  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


def _must_not_run(*args, **kwargs):
    raise AssertionError('an import must not check a row')


class NoFixImportTriggerTestCase(unittest.TestCase):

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
        pt = NativeProduct(name="Type I01")
        cls.db.session.add(pt); cls.db.session.flush()
        prod = NativeProject(name="Prod I01", prod_type_id=pt.id)
        cls.db.session.add(prod); cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env); cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan I01")
        cls.db.session.add(tool); cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.clock = 0.0
        self.tick = 0.0
        self.registry_calls = []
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
        if package_name.startswith('fixed-'):
            return RegistryCheckResult(ok=True, latest_version='2.0.0')
        return RegistryCheckResult(ok=True, latest_version=None)

    def _advisory_for(self, cve, ecosystem, package_name, *args, **kwargs):
        patched = '2.0.0' if package_name.startswith('fixed-') else None
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-i01'], 'advisory_urls': [],
            'affected_packages': [{'ecosystem': 'pip', 'name': package_name,
                                   'vulnerable_version_range': '< 2.0.0' if patched else '>= 0',
                                   'first_patched_version': patched}],
            'machine_verified_package_mismatch': False,
            'fetched_at': _now().isoformat(),
        }

    # -- builders -------------------------------------------------------------------------------------------------

    def _finding(self, package, file_path='requirements.txt', **kwargs):
        defaults = {
            'test_id': self.test.id, 'title': f'Vulnerability in {package}', 'severity': 'High',
            'active': True, 'component_name': package, 'component_version': '1.0.0', 'file_path': file_path,
            'tags': ['sca'], 'mitigation': '', 'risk_level': 'high', 'cve': 'CVE-2026-0001',
            'date': date.today(),
        }
        defaults.update(kwargs)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _held(self, package, due_days_ago=2):
        """An awaiting-fix acceptance in force whose recheck is due."""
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

    def _import(self, findings, purl_hints=None):
        """What `ImportService` calls after its commit, with every check path made to fail loudly."""
        with patch.object(svc, '_perform_no_fix_check', side_effect=_must_not_run), \
                patch.object(svc, '_resolve_and_track_ambiguous_findings', side_effect=_must_not_run):
            return svc.trigger_no_fix_check(self.app, [f.id for f in findings], purl_hints=purl_hints)

    def _rows(self, findings):
        self.db.session.expire_all()
        ids = [f.id for f in findings]
        return (self.db.session.query(NativeNoFixAutoRA).filter(NativeNoFixAutoRA.finding_id.in_(ids))
                .order_by(NativeNoFixAutoRA.finding_id).all())

    def _no_fix_acceptances(self):
        return self.db.session.query(NativeRiskAcceptance).filter(NativeRiskAcceptance.origin == 'no_fix').count()

    def _night(self, **kwargs):
        return svc.run_no_fix_daily_job(self.app, **kwargs)

    # -- the import -----------------------------------------------------------------------------------------------

    def test_an_import_with_many_rows_queues_them_due_and_checks_none(self):
        findings = [self._finding(f'nofix-imp-{n}') for n in range(svc._SWEEP_PAGE_SIZE + 30)]
        counts = self._import(findings)
        self.assertEqual(counts, {'queued': len(findings), 'ineligible': 0})
        self.assertEqual(self.registry_calls, [], 'no registry request inside the import')
        self.assertFalse(hasattr(svc, 'threading'), 'the import path starts no thread')
        rows = self._rows(findings)
        self.assertEqual(len(rows), len(findings))
        for row in rows:
            self.assertEqual(row.status, 'pending')
            self.assertEqual(row.ecosystem, 'pypi')
            self.assertIsNone(row.next_check_at, 'queued rows are due for the next pass')
            self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(self._no_fix_acceptances(), 0, 'an import makes no acceptance')

    def test_an_ineligible_finding_is_recorded_and_an_unnamed_one_waits_for_the_unknown_slice(self):
        ineligible = self._finding('left-pad', tags=['sca', 'derived'])      # application-derived: never accepted
        unnamed = self._finding('axios', file_path='app.bin')
        counts = self._import([ineligible, unnamed])
        self.assertEqual(counts['queued'], 1)
        by_finding = {r.finding_id: r for r in self._rows([ineligible, unnamed])}
        self.assertEqual(by_finding[ineligible.id].status, 'ineligible')
        self.assertTrue(by_finding[ineligible.id].skip_reason)
        row = by_finding[unnamed.id]
        self.assertEqual((row.status, row.ecosystem, row.package_name), ('pending', 'unknown', 'axios'))
        self.assertIsNone(row.next_check_at)

        # The night's unknown-ecosystem slice names it (here a probe answers npm) and checks it in the same page.
        with patch.object(svc, '_probe_registries_for_ecosystem', new=lambda name, ver, **k: ('npm', name)):
            summary = self._night()
        self.assertEqual(summary['slices']['unknown']['rows'], 1)
        row = self._rows([unnamed])[0]
        self.assertEqual(row.ecosystem, 'npm')
        self.assertIn('axios', self.registry_calls)
        self.assertNotEqual(row.status, 'checking')

    def test_a_repeated_dispatch_queues_each_finding_once(self):
        findings = [self._finding(f'nofix-twice-{n}') for n in range(3)]
        self.assertEqual(self._import(findings)['queued'], 3)
        self.assertEqual(self._import(findings)['queued'], 0)
        self.assertEqual(len(self._rows(findings)), 3)

    # -- the next pass --------------------------------------------------------------------------------------------

    def test_the_next_night_takes_the_queued_rows_first_in_pages(self):
        older = self._finding('nofix-older')
        self.db.session.add(NativeNoFixAutoRA(
            finding_id=older.id, ecosystem='pypi', package_name='nofix-older', installed_version='1.0.0',
            status='pending', failure_streak=0, next_check_at=_now() - timedelta(days=3),
            last_checked_at=_now() - timedelta(days=30)))
        self.db.session.commit()
        findings = [self._finding(f'nofix-next-{n}') for n in range(5)]
        self._import(findings)
        with patch.object(svc, '_SWEEP_PAGE_SIZE', 2):
            summary = self._night()
        self.assertEqual(summary['ended_by'], 'complete')
        self.assertEqual(summary['slices']['main']['rows'], 6)
        self.assertEqual(summary['slices']['main']['pages'], 3)
        # A page's registry answers are fetched in parallel, so the order inside a page is free; the pages are not.
        pages = [set(self.registry_calls[i:i + 2]) for i in (0, 2, 4)]
        self.assertEqual(pages, [{'nofix-next-0', 'nofix-next-1'}, {'nofix-next-2', 'nofix-next-3'},
                                 {'nofix-next-4', 'nofix-older'}],
                         'a NULL due date sorts first: the import rows are the first pages')
        self.assertEqual(summary['accepted'], 6)
        for row in self._rows(findings):
            self.assertEqual(row.status, 'active')
            self.assertIsNotNone(row.risk_acceptance_id)

    def test_the_acceptance_cap_holds_across_the_import_and_the_night(self):
        findings = [self._finding(f'nofix-cap-{n}') for n in range(5)]
        self._import(findings)
        self.assertEqual(self._no_fix_acceptances(), 0)
        with patch.object(svc, '_NEW_ACCEPTANCE_LIMIT', 2):
            first = self._night()
            self.assertEqual(first['accepted'], 2)
            self.assertTrue(first['cap_reached'])
            self.assertEqual(self._no_fix_acceptances(), 2, 'the import added nothing to the night\'s cap')
            waiting = [r for r in self._rows(findings) if r.status == 'pending']
            self.assertEqual(len(waiting), 3)
            for row in waiting:
                self.assertIsNone(row.next_check_at, 'a row past the cap stays due')
            second = self._night()
        self.assertEqual(second['accepted'], 2, 'the next night takes the rows that waited')
        self.assertEqual(self._no_fix_acceptances(), 4)

    def test_a_published_fix_reopens_on_the_first_page_after_a_large_import(self):
        held = self._held('fixed-held')
        findings = [self._finding(f'nofix-big-{n}') for n in range(12)]
        self._import(findings)
        # Each registry answer costs 3000 s of the 3600 s budget: the night reads the acceptance page and then stops.
        self.tick = 3000
        with patch.object(svc, '_SWEEP_PAGE_SIZE', 5):
            summary = self._night()
        self.assertEqual(summary['ended_by'], 'budget')
        self.assertEqual(summary['reopened'], 1, 'the acceptance slice runs first, before the import rows')
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeNoFixAutoRA, held.id).status, 'reopened')
        self.assertEqual(self.registry_calls[0], 'fixed-held')
        still_due = [r for r in self._rows(findings) if r.status == 'pending' and r.next_check_at is None]
        self.assertEqual(len(still_due), len(findings), 'the import rows the night did not reach stay due')

    # -- double processing ----------------------------------------------------------------------------------------

    def test_no_row_is_checked_twice_by_the_night_and_a_manual_sweep(self):
        findings = [self._finding(f'nofix-once-{n}') for n in range(4)]
        self._import(findings)
        self._night()
        self.assertEqual(sorted(self.registry_calls), sorted(f'nofix-once-{n}' for n in range(4)))
        # The manual sweep is the same function; it finds nothing due among these rows.
        again = self._night()
        self.assertEqual(sorted(self.registry_calls), sorted(f'nofix-once-{n}' for n in range(4)))
        self.assertEqual(again['slices']['main']['rows'], 0)
        self.assertEqual(again['accepted'], 0)

    def test_a_row_held_by_a_running_check_is_not_taken(self):
        """A row another worker holds (`checking`) is neither selected nor claimed: the import adds no second way in."""
        findings = [self._finding('nofix-held-elsewhere')]
        self._import(findings)
        row = self._rows(findings)[0]
        row.status = 'checking'
        row.last_checked_at = _now()
        self.db.session.commit()
        summary = self._night()
        self.assertEqual(self.registry_calls, [])
        self.assertEqual(summary['accepted'], 0)
        self.assertEqual(self._rows(findings)[0].status, 'checking')


if __name__ == '__main__':
    unittest.main()
