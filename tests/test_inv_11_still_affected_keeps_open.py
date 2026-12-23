"""INV-11-F1: Inventory Watch does not close a finding as `package_gone` while a version the environment's lists now
hold is still inside the advisory's range and nothing else tracks it.

Plan: internal plan INV-11. Written to be run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_11_still_affected_keeps_open.py
tests/test_inventory_match_lifecycle.py tests/test_inv_09_jdk_identity.py -q -n 2`.

- a move to another version still in the range keeps the finding open, with one `inventory_match_version_moved` event
  (not repeated on the next pass);
- a move to the fixed version still closes it as mitigated (`inventory_match:package_gone`);
- a format change of the same release (`21.0.13.0.11` -> JEP 223 `21.0.13`) does not close it;
- when the new version has its own Inventory Watch finding, the old one closes as before (one record per version).
"""
import json
import os
import sys
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import KEY, SBOM, InventoryBase

CVE = 'CVE-2026-114938'
RANGE = '>=21, <21.0.13.1.2'


class StillAffectedTest(InventoryBase):

    def setUp(self):
        super().setUp()
        with self.db.engine.begin() as conn:
            for table in ('n_internal_advisory', 'n_cve_source_record', 'n_vuln_intel_ingest_log', 'n_review_case'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'internal_advisory%'"))
        from services import internal_advisory_service as ias
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._list('21.0.13.0.10')
        advisory = ias.create_draft(
            self.db.session, self.admin, title='JDK flaw (internal notice)', description='Seen in the wild.', cve=CVE,
            severity='Critical', references=['https://example.test/notice'],
            affected=[{'ecosystem': 'jdk', 'package': 'corretto', 'vulnerable_version_range': RANGE,
                       'first_patched_version': '21.0.13.1.2'}])
        ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        self.finding = self._open_all()['21.0.13.0.10']

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _list(self, version):
        """The environment's SBOM stream now lists Corretto at `version` (it replaces the stream's earlier list)."""
        self.scan([('jdk', '', 'corretto', version)], tool=SBOM)

    def _open_all(self):
        """Switch Inventory Watch on, open every eligible target; the findings by version."""
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        self.settings.set(KEY, 'true')
        self.inv.create_findings(self.db.session, settings=self.settings)
        self.db.session.expire_all()
        rows = self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind == self.inv.KIND).all()
        return {derived.parse_uid(f.unique_id_from_tool)[3]: f for f in rows}

    def _pass(self):
        return self.inv.lifecycle_pass(self.db.session, settings=self.settings)

    def _is_open(self, finding_id):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding.id).filter(
            NativeFinding.id == finding_id, FindingsService._robust_active_filter()).first() is not None

    def _events(self, event_type):
        from models.native import NativeFindingLifecycleEvent as Event
        return (self.db.session.query(Event).filter_by(finding_id=self.finding.id, event_type=event_type)
                .order_by(Event.id).all())

    # -- tests --------------------------------------------------------------------------------------------------------

    def test_a_move_to_another_affected_version_keeps_it_open(self):
        self.settings.set(KEY, 'false')            # production today: nothing would open the new version
        self._list('21.0.13.0.11')
        decision, detail = self.inv.lifecycle_decision(self.db.session, self.finding)
        self.assertEqual((decision, detail['moved_to']), (self.inv.LIFECYCLE_KEEP, ['21.0.13.0.11']))
        stats = self._pass()
        self.assertEqual((stats['mitigated'], stats['kept_still_affected']), (0, 1))
        self.assertTrue(self._is_open(self.finding.id))
        events = self._events(self.inv.EVENT_VERSION_MOVED)
        self.assertEqual(len(events), 1)
        self.assertEqual(json.loads(events[0].payload_json)['versions'], ['21.0.13.0.11'])
        self.assertIn('keeps this finding open', events[0].reason)
        self._pass()                                # the same evidence is not recorded twice
        self.assertEqual(len(self._events(self.inv.EVENT_VERSION_MOVED)), 1)
        self.assertEqual(self._events('mitigated'), [])

    def test_a_move_to_the_fixed_version_still_closes_it(self):
        self._list('21.0.13.1.2')
        stats = self._pass()
        self.assertEqual((stats['mitigated'], stats['kept_still_affected']), (1, 0))
        self.assertFalse(self._is_open(self.finding.id))
        closed = self._events('mitigated')
        self.assertEqual(len(closed), 1)
        self.assertEqual(closed[0].decision_ref, 'inventory_match:package_gone')
        self.assertIn('they list corretto 21.0.13.1.2', closed[0].reason)
        self.assertEqual(self._events(self.inv.EVENT_VERSION_MOVED), [])

    def test_a_format_change_of_the_same_release_does_not_close_it(self):
        # rpm `1:21.0.13.0.11-…` gives `21.0.13.0.11`; a tarball JDK's `21.0.13+11-LTS` gives JEP 223 `21.0.13`.
        self._list('21.0.13')
        stats = self._pass()
        self.assertEqual(stats['mitigated'], 0)
        self.assertTrue(self._is_open(self.finding.id))
        self.assertEqual(len(self._events(self.inv.EVENT_VERSION_MOVED)), 1)

    def test_a_new_version_with_its_own_finding_closes_the_old_one(self):
        self._list('21.0.13.0.11')
        successor = self._open_all()['21.0.13.0.11']   # switch on: the new version is its own record
        stats = self._pass()
        self.assertEqual((stats['mitigated'], stats['kept_still_affected']), (1, 0))
        self.assertFalse(self._is_open(self.finding.id))
        self.assertTrue(self._is_open(successor.id))


if __name__ == '__main__':
    unittest.main()
