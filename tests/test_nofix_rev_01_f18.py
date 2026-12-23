"""NOFIX-REV-01-F18: KEV and urgent reach every awaiting-fix acceptance in force every night.

A KEV listing or an `urgent` risk level used to revoke an acceptance only when its tracking row was next due, and a row
whose checks establish nothing backs off to 7, 14, 28 and 30 days, so a CVE that became KEV could stay accepted for a
month. `retire_threat_intel_blocked_acceptances` asks `kev_or_urgent_blocker` of every acceptance in force, whatever
`next_check_at` says, and ends the blocked ones through the one retire path (owner decision Q-C: only KEV and urgent).
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeNote,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeRiskAcceptanceRevision,
    NativeScanTool,
    NativeTest,
    NativeVulnIntel,
)
from services import no_fix_auto_ra_service as svc  # noqa: E402
from services import no_fix_retire_text  # noqa: E402
from services.job_health_service import JobOutcome  # noqa: E402
from tests import pg_support  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


class NoFixThreatIntelStepTestCase(unittest.TestCase):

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
        pt = NativeProduct(name="Type F18")
        cls.db.session.add(pt)
        cls.db.session.flush()
        prod = NativeProject(name="Prod F18", prod_type_id=pt.id)
        cls.db.session.add(prod)
        cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env)
        cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F18")
        cls.db.session.add(tool)
        cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.commit()
        cls.counter = 0

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.retired_mails = []
        self.digests = []
        patches = [
            patch('services.no_fix_auto_ra_service._get_product_contacts',
                  new=lambda *a, **k: [{'email': 'owner@f18.test', 'name': 'Owner'}]),
            patch('services.no_fix_auto_ra_service.send_no_fix_reopened', new=lambda *a, **k: True),
            patch('services.no_fix_auto_ra_service.send_no_fix_retired', new=self._retired_mail),
            patch('services.no_fix_auto_ra_service.send_no_fix_digest', new=self._digest),
            # A registry is never asked by this step; if a row were rechecked the test must not reach one.
            patch('services.no_fix_auto_ra_service._run_registry_check_values',
                  side_effect=AssertionError('the threat-intel step asked a registry')),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.db.session.rollback()
        for model in (NativeNote, AuditLog, NativeNoFixAutoRA, NativeRiskAcceptanceFinding,
                      NativeRiskAcceptanceRevision, NativeRiskAcceptance, NativeFinding, NativeVulnIntel):
            self.db.session.query(model).delete()
        self.db.session.commit()

    # -- doubles ------------------------------------------------------------------------------------------------

    def _retired_mail(self, users, finding_dict, row, kind, reason=None):
        self.retired_mails.append((row.finding_id, kind, reason))
        return True

    def _digest(self, users, name, product_id, accepted, reopened, ended=None):
        self.digests.append({'accepted': accepted, 'reopened': reopened, 'ended': ended or []})
        return True

    # -- builders -----------------------------------------------------------------------------------------------

    def _held(self, cve=None, next_in_days=30, **finding_kw):
        """An acceptance in force whose row is NOT due for `next_in_days` days (a legacy row that backed off)."""
        type(self).counter += 1
        n = type(self).counter
        defaults = {
            'test_id': self.test.id, 'title': f'Vulnerability in pkg-{n}', 'severity': 'High', 'active': False,
            'risk_accepted': True, 'component_name': f'pkg-{n}', 'component_version': '1.0.0', 'tags': ['sca'],
            'mitigation': '', 'risk_level': 'high', 'cve': cve or f'CVE-2026-{1000 + n}', 'date': date.today(),
        }
        defaults.update(finding_kw)
        finding = NativeFinding(**defaults)
        self.db.session.add(finding)
        self.db.session.flush()
        ra = NativeRiskAcceptance(name=f'Auto: No Fix Available (pkg-{n})', proof='x', status='approved',
                                  approved_at=_now(), origin='no_fix')
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        row = NativeNoFixAutoRA(
            finding_id=finding.id, ecosystem='pypi', package_name=finding.component_name, installed_version='1.0.0',
            status='active', risk_acceptance_id=ra.id, outcome='unknown', failure_streak=4,
            last_checked_at=_now() - timedelta(days=2), next_check_at=_now() + timedelta(days=next_in_days))
        self.db.session.add(row)
        self.db.session.commit()
        return finding, ra, row

    def _kev(self, cve, listed=True):
        self.db.session.merge(NativeVulnIntel(cve=cve, kev_listed=listed, epss_score=0.5))
        self.db.session.commit()

    def _night(self):
        return svc.run_no_fix_daily_job(self.app, allow_new_acceptances=False)

    def _reload(self, *objs):
        self.db.session.expire_all()
        return [self.db.session.get(type(o), o.id) for o in objs]

    def _notes(self):
        return [n.entry for n in self.db.session.query(NativeNote).all()]

    # -- tests ----------------------------------------------------------------------------------------------------

    def test_f18_a_cve_that_becomes_kev_revokes_the_acceptance_the_same_night(self):
        finding, ra, row = self._held(cve='CVE-2026-5001')
        self._kev('CVE-2026-5001')
        summary = self._night()
        row, ra, finding = self._reload(row, ra, finding)
        # The row was not due for 30 days; the acceptance ended tonight.
        self.assertEqual(row.status, 'ineligible')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(row.retired_risk_acceptance_id, ra.id)
        self.assertEqual(ra.status, 'rejected')
        self.assertFalse(finding.risk_accepted)
        self.assertTrue(finding.active)
        self.assertEqual(summary['threat_intel']['revoked'], 1)
        self.assertEqual(summary['ended'], 1)

    def test_f18_the_revoke_is_announced_once_as_threat_intel(self):
        finding, ra, row = self._held(cve='CVE-2026-5002')
        self._kev('CVE-2026-5002')
        self._night()
        self.assertEqual(self.retired_mails, [(finding.id, no_fix_retire_text.THREAT_INTEL,
                                               'CVE is listed in the CISA KEV catalog')])
        notes = self._notes()
        self.assertEqual(len(notes), 1)
        self.assertIn('KEV', notes[0])
        self.assertEqual(len(self.digests), 1)
        self.assertEqual([d['kind'] for d in self.digests[0]['ended']], ['threat_intel'])
        audit = self.db.session.query(AuditLog).filter_by(action='auto_ra_ineligible').all()
        self.assertEqual(len(audit), 1)

    def test_f18_urgent_revokes_the_acceptance_the_same_night(self):
        finding, ra, row = self._held(risk_level='urgent')
        self._night()
        row, ra = self._reload(row, ra)
        self.assertEqual(row.status, 'ineligible')
        self.assertEqual(ra.status, 'rejected')
        self.assertEqual([k for _f, k, _r in self.retired_mails], [no_fix_retire_text.THREAT_INTEL])
        self.assertIn('Urgent', self._notes()[0])

    def test_f18_a_malicious_package_is_revoked_whatever_its_risk_level_says(self):
        finding, ra, row = self._held(derived_kind='malicious_package', risk_level='low')
        self._night()
        row, ra = self._reload(row, ra)
        self.assertEqual(row.status, 'ineligible')
        self.assertEqual(ra.status, 'rejected')
        self.assertEqual([k for _f, k, _r in self.retired_mails], [no_fix_retire_text.THREAT_INTEL])

    def test_f18_unscored_and_stale_scored_findings_revoke_nothing(self):
        unscored = self._held(cve='CVE-2026-5003', risk_level=None)
        # A score older than the intel row (the rescore failed or was capped): the intel is not KEV, so it is only stale.
        stale = self._held(cve='CVE-2026-5004', intel_scored_at=_now() - timedelta(days=5))
        self._kev('CVE-2026-5004', listed=False)
        summary = self._night()
        for finding, ra, row in (unscored, stale):
            row, ra = self._reload(row, ra)
            self.assertEqual(row.status, 'active')
            self.assertEqual(row.risk_acceptance_id, ra.id)
            self.assertEqual(ra.status, 'approved')
        self.assertEqual(summary['threat_intel']['revoked'], 0)
        self.assertEqual(self.retired_mails, [])
        self.assertEqual(self._notes(), [])

    def test_f18_an_unreachable_intel_table_revokes_nothing(self):
        from services.threat_intel_service import _IntelMap
        failed = _IntelMap()
        failed.failed = True
        finding, ra, row = self._held(cve='CVE-2026-5005')
        self._kev('CVE-2026-5005')
        with patch('services.priority_service.bulk_lookup_vuln_intel', return_value=failed):
            summary = self._night()
        row, ra = self._reload(row, ra)
        self.assertEqual(row.status, 'active')
        self.assertEqual(ra.status, 'approved')
        self.assertEqual(summary['threat_intel']['transient'], 1)
        self.assertEqual(summary['threat_intel']['revoked'], 0)

    def test_f18_the_second_night_does_nothing(self):
        finding, ra, row = self._held(cve='CVE-2026-5006')
        self._kev('CVE-2026-5006')
        first = self._night()
        second = self._night()
        self.assertEqual(first['threat_intel']['revoked'], 1)
        self.assertEqual(second['threat_intel']['examined'], 0)
        self.assertEqual(second['threat_intel']['revoked'], 0)
        self.assertEqual(len(self._notes()), 1)
        self.assertEqual(len(self.retired_mails), 1)
        self.assertEqual(len(self.digests), 1)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='auto_ra_ineligible').count(), 1)

    def test_f18_only_acceptances_in_force_are_examined(self):
        # Not blocked, not in force: a finding no longer covered, an acceptance a person revoked, a terminal finding.
        uncovered = self._held(cve='CVE-2026-5010', risk_accepted=False)
        revoked_by_person = self._held(cve='CVE-2026-5011')
        revoked_by_person[1].status = 'revoked'
        terminal = self._held(cve='CVE-2026-5012', mitigated=_now())
        self.db.session.commit()
        for cve in ('CVE-2026-5010', 'CVE-2026-5011', 'CVE-2026-5012'):
            self._kev(cve)
        summary = self._night()
        self.assertEqual(summary['threat_intel']['examined'], 0)
        for finding, ra, row in (uncovered, revoked_by_person, terminal):
            row, = self._reload(row)
            self.assertEqual(row.status, 'active')
        self.assertEqual(self.retired_mails, [])

    def test_f18_the_bound_holds_and_the_rest_follow_the_next_night(self):
        held = []
        for i in range(5):
            cve = f'CVE-2026-{6000 + i}'
            held.append(self._held(cve=cve))
            self._kev(cve)
        with patch.object(svc, '_THREAT_INTEL_REVOKE_LIMIT', 2):
            first = self._night()
            second = self._night()
            third = self._night()
        self.assertEqual([s['threat_intel']['revoked'] for s in (first, second, third)], [2, 2, 1])
        self.assertEqual([s['threat_intel']['deferred'] for s in (first, second, third)], [3, 1, 0])
        for _finding, ra, row in held:
            row, ra = self._reload(row, ra)
            self.assertEqual(row.status, 'ineligible')
            self.assertEqual(ra.status, 'rejected')
        # Each one announced once, in id order.
        self.assertEqual([f for f, _k, _r in self.retired_mails], [h[0].id for h in held])

    def test_f18_the_production_case_fits_in_one_night(self):
        """264 acceptances in force in production, every one blocked: three nights at the bound, never more."""
        self.assertEqual(svc._THREAT_INTEL_REVOKE_LIMIT, 100)
        self.assertEqual(-(-264 // svc._THREAT_INTEL_REVOKE_LIMIT), 3)

    def test_f18_a_failure_of_the_step_does_not_stop_the_night(self):
        finding, ra, row = self._held(cve='CVE-2026-5020')
        with patch.object(svc, 'retire_threat_intel_blocked_acceptances', side_effect=RuntimeError('boom')):
            summary = self._night()
        self.assertEqual(summary['threat_intel']['failed'], 1)
        row, = self._reload(row)
        self.assertEqual(row.status, 'active')

    def test_f18_the_counts_reach_job_health(self):
        finding, ra, row = self._held(cve='CVE-2026-5030')
        self._kev('CVE-2026-5030')
        outcome = JobOutcome()
        svc.report_job_summary(outcome, self._night())
        self.assertIn('1 revoked for KEV or urgent', outcome.detail)


if __name__ == '__main__':
    unittest.main()
