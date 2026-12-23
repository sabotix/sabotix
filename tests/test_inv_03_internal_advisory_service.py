"""INV-03 part 1: internal advisories (the security team's own zero-day record) and Inventory Watch.

Plan: internal plan INV-03. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_03_internal_advisory_service.py
tests/test_inventory_match_service.py tests/test_inventory_match_lifecycle.py -q -n 2`.

- migration 247 creates the two tables and is a no-op when run again;
- a draft writes nothing to `n_advisory_intel`; publishing writes one `source='internal'` row per range, with its audit
  row under the person; only staff writes;
- an advisory without a CVE (K5) opens a finding keyed by `INT-<id>`, with no CVE, its own severity (K3) and no K12
  unconfirmed run; it is not counted as `no_cve`;
- K3: the CVE's merged CVSS goes before the internal severity;
- withdrawing deletes the rows and closes the finding at once (`record_withdrawn`), without a fresh feed sync and past
  `WITHDRAWN_CLOSE_MAX`; a reason is required;
- editing a published advisory to a narrower range closes the finding (`record_narrowed`); its CVE cannot be changed;
- an unreadable range is refused at saving and at publication;
- the feed's ingest and its withdrawal delete never touch `INT-` rows.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, KEY, InventoryBase, now

CVE = 'CVE-2026-12345'
RANGE = '>=1.0.0, <1.4.2'


class _Base(InventoryBase):

    def setUp(self):
        super().setUp()
        with self.db.engine.begin() as conn:
            for table in ('n_internal_advisory', 'n_cve_source_record', 'n_vuln_intel_ingest_log', 'n_review_case'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'internal_advisory%'"))
        from services import internal_advisory_service as ias
        self.ias = ias
        self.settings = self.app.config['SETTINGS_SERVICE']

    def _switch(self, on):
        self.settings.set(KEY, 'true' if on else 'false')

    def _draft(self, *, cve=None, severity='High', rng=RANGE, fixed='1.4.2', package='left-pad', **kwargs):
        return self.ias.create_draft(
            self.db.session, self.admin, title='Left-pad RCE (internal notice)', description='Seen in the wild.',
            cve=cve, severity=severity, references=['https://example.test/notice'],
            affected=[{'ecosystem': 'npm', 'package': package, 'vulnerable_version_range': rng,
                       'first_patched_version': fixed}], **kwargs)

    def _intel_rows(self, advisory_id=None):
        from models.native import NativeAdvisoryIntel
        self.db.session.expire_all()
        query = self.db.session.query(NativeAdvisoryIntel)
        if advisory_id:
            query = query.filter(NativeAdvisoryIntel.advisory_id == advisory_id)
        return query.order_by(NativeAdvisoryIntel.id).all()

    def _findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return (self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind == self.inv.KIND)
                .order_by(NativeFinding.id).all())

    def _open(self, finding):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        return self.db.session.query(NativeFinding.id).filter(
            NativeFinding.id == finding.id, FindingsService._robust_active_filter()).first() is not None

    def _audits(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    def _published_with_finding(self, **kwargs):
        """A published internal advisory on npm left-pad and its open Inventory Watch finding in env1."""
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        advisory = self._draft(**kwargs)
        self.ias.publish(self.db.session, advisory.id, self.admin)
        self._switch(True)
        result = self.inv.create_findings(self.db.session, settings=self.settings)
        self.assertEqual(result['created'], 1, result)
        return advisory, self._findings()[0]


class MigrationTest(_Base):

    def test_migration_247_creates_the_tables_and_is_a_no_op_when_run_again(self):
        from services.migration_service import _migrate_247_internal_advisory as m247
        self.assertFalse(m247(self.app), 'the model built the tables already')
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP TABLE n_internal_advisory_affected'))
            conn.execute(text('DROP TABLE n_internal_advisory'))
        self.assertTrue(m247(self.app))
        self.assertFalse(m247(self.app))
        with self.db.engine.begin() as conn:
            for table in ('n_internal_advisory', 'n_internal_advisory_affected'):
                self.assertIsNotNone(conn.execute(text('SELECT to_regclass(:t)'), {'t': table}).scalar())
            self.assertEqual(conn.execute(text(
                "SELECT count(*) FROM pg_attribute WHERE attrelid = to_regclass('n_advisory_intel') "
                "AND attname = 'severity' AND NOT attisdropped")).scalar(), 0, 'n_advisory_intel is not altered')


class PublishTest(_Base):

    def test_a_draft_writes_nothing_and_publishing_writes_internal_rows_with_its_audit(self):
        advisory = self._draft(cve=CVE)
        self.assertEqual(advisory.advisory_id, f'INT-{advisory.id}')
        self.assertEqual(advisory.status, 'draft')
        self.assertEqual(self._intel_rows(), [])
        self.assertEqual(len(self._audits('internal_advisory_draft_saved')), 1)
        self.ias.publish(self.db.session, advisory.id, self.admin)
        rows = self._intel_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.advisory_id, row.cve, row.source, row.ecosystem, row.package_name,
                          row.vulnerable_version_range, row.first_patched_version),
                         (advisory.advisory_id, CVE, 'internal', 'npm', 'left-pad', RANGE, '1.4.2'))
        self.assertEqual(row.advisory_url, 'https://example.test/notice')
        self.assertIsNotNone(row.published_at)
        audits = self._audits('internal_advisory_publish')
        self.assertEqual(len(audits), 1)
        self.assertEqual((audits[0].user_id, audits[0].target_type, audits[0].target_id),
                         ('s01_admin', 'internal_advisory', str(advisory.id)))
        with self.assertRaises(self.ias.AdminInputError):
            self.ias.publish(self.db.session, advisory.id, self.admin)

    def test_only_staff_writes(self):
        from models import User
        reader = self.db.session.get(User, 'inv03_manager')
        if reader is None:
            reader = User(id='inv03_manager', name='inv03_manager', email='inv03_manager@test.com')
            reader.role = 'manager'
            self.db.session.add(reader)
            self.db.session.commit()
        with self.assertRaises(PermissionError):
            self.ias.create_draft(self.db.session, reader, title='x', affected=[])
        advisory = self._draft()
        with self.assertRaises(PermissionError):
            self.ias.publish(self.db.session, advisory.id, reader)
        self.assertEqual(self._intel_rows(), [])

    def test_an_unreadable_range_is_refused_at_saving_and_at_publication(self):
        with self.assertRaises(self.ias.AdminInputError) as caught:
            self._draft(rng='between 1 and 2')
        self.assertIn('cannot be read', str(caught.exception))
        with self.assertRaises(self.ias.AdminInputError):
            self._draft(rng=None, fixed=None, package='')
        advisory = self._draft()
        self.db.session.execute(text("UPDATE n_internal_advisory_affected SET vulnerable_version_range = '>= 1.0 x'"))
        self.db.session.commit()
        with self.assertRaises(self.ias.AdminInputError):
            self.ias.publish(self.db.session, advisory.id, self.admin)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(advisory), advisory.id).status, 'draft')
        self.assertEqual(self._intel_rows(), [])

    def test_the_fields_are_checked(self):
        for kwargs in ({'cve': 'CVE-26-1'}, {'severity': 'Severe'}, {'cvss_score': '11'}):
            with self.assertRaises(self.ias.AdminInputError):
                self._draft(**kwargs)
        with self.assertRaises(self.ias.AdminInputError):
            self.ias.create_draft(self.db.session, self.admin, title='x', references=['javascript:alert(1)'])
        with self.assertRaises(self.ias.AdminInputError):
            # INV-06 part 3: an OS key (`debian`) and `jdk` are accepted now; the distribution row `os` never is.
            self.ias.validate_affected([{'ecosystem': 'os', 'package': 'debian'}])
        rows = self.ias.validate_affected([{'ecosystem': 'PyPI', 'package': 'Foo_Bar', 'vulnerable_version_range': '<2.0'}])
        self.assertEqual((rows[0]['ecosystem'], rows[0]['package_name'], rows[0]['name_as_typed']),
                         ('pypi', 'foo-bar', 'Foo_Bar'))


class MatchingTest(_Base):

    def test_an_advisory_without_a_cve_opens_a_finding_keyed_by_its_id(self):
        advisory, finding = self._published_with_finding(severity='Critical')
        key = advisory.advisory_id.upper()
        self.assertIsNone(finding.cve)
        self.assertEqual(finding.advisory_id, key)
        self.assertTrue(finding.unique_id_from_tool.startswith(f'derived:advisory|{key}|npm|left-pad|1.0.0'))
        self.assertEqual(finding.severity, 'Critical')
        self.assertNotIn('severity:unrated', finding.tags)
        self.assertTrue(finding.title.startswith(f'{key}: left-pad 1.0.0'))
        self.assertEqual(self.inv.evaluate(self.db.session)['counts']['no_cve'], 0)

    def test_a_scanner_run_after_publication_is_no_unconfirmed_run_without_a_cve(self):
        from models.native import NativeFindingLifecycleEvent
        self.scan([('npm', '', 'left-pad', '1.0.0')], scan_date=date.today() - timedelta(days=5))
        advisory = self._draft()
        self.ias.publish(self.db.session, advisory.id, self.admin)
        self.db.session.execute(text("UPDATE n_advisory_intel SET published_at = :t WHERE source = 'internal'"),
                                {'t': now() - timedelta(days=30)})
        self.db.session.commit()
        target = self.only()
        self.assertFalse(target['scanner_ran_after_advisory'])
        self._switch(True)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 1)
        self.scan([('npm', '', 'left-pad', '1.0.0')], tool=DC, title='stream')
        self.scan([('npm', '', 'left-pad', '1.0.0')], tool=DC, title='second stream')
        stats = self.inv.lifecycle_pass(self.db.session, settings=self.settings)
        self.assertEqual(stats['unconfirmed'], 0, stats)
        finding = self._findings()[0]
        self.assertEqual(self.db.session.query(NativeFindingLifecycleEvent).filter_by(
            finding_id=finding.id, event_type=self.inv.EVENT_UNCONFIRMED).count(), 0)
        self.assertTrue(self._open(finding))

    def test_k3_the_cves_merged_cvss_goes_before_the_internal_severity(self):
        from models.native import NativeCveSourceRecord
        advisory = self._draft(cve=CVE, severity='Low')
        self.ias.publish(self.db.session, advisory.id, self.admin)
        self.assertEqual(self.inv.severity_for(self.db.session, CVE, advisory_ids=[advisory.advisory_id])[:2],
                         ('Low', None), 'no CVSS yet: the internal severity')
        self.db.session.add(NativeCveSourceRecord(cve=CVE, source='nvd', cvss=[
            {'version': '3.1', 'score': 9.8, 'severity': 'CRITICAL', 'provider': 'nvd',
             'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}]))
        self.db.session.commit()
        self.assertEqual(self.inv.severity_for(self.db.session, CVE, advisory_ids=[advisory.advisory_id])[:2],
                         ('Critical', 9.8))
        self.assertEqual(self.inv.severity_for(self.db.session, 'CVE-2026-99999', advisory_ids=['GHSA-x'])[0],
                         'Medium', 'a feed-only target keeps the K6 fallback')

    def test_an_advisory_with_a_cve_joins_the_feed_rows_of_that_cve(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-feed-0001', CVE, 'npm', 'left-pad', rng='== 0.9.0')
        advisory = self._draft(cve=CVE)
        self.ias.publish(self.db.session, advisory.id, self.admin)
        target = self.only()
        self.assertEqual(target['cve'], CVE)
        self.assertEqual(target['advisory_ids'], ['GHSA-feed-0001', advisory.advisory_id])


class WithdrawAndEditTest(_Base):

    def test_withdrawing_deletes_the_rows_and_closes_the_finding_at_once(self):
        advisory, finding = self._published_with_finding()
        with self.assertRaises(self.ias.AdminInputError):
            self.ias.withdraw(self.db.session, advisory.id, self.admin, reason='  ')
        # No advisory sync ever ran here (no ingest log): an internal advisory's own word needs none. The bound on
        # withdrawn closures does not hold a person's withdrawal either.
        with patch.object(self.inv, 'WITHDRAWN_CLOSE_MAX', 0):
            self.ias.withdraw(self.db.session, advisory.id, self.admin, reason='Wrong package')
        self.assertEqual(self._intel_rows(advisory.advisory_id), [])
        self.db.session.expire_all()
        stored = self.db.session.get(type(advisory), advisory.id)
        self.assertEqual((stored.status, stored.withdraw_reason, stored.withdrawn_by_id),
                         ('withdrawn', 'Wrong package', 's01_admin'))
        finding = self._findings()[0]
        self.assertTrue(finding.out_of_scope)
        self.assertFalse(self._open(finding))
        self.assertEqual(len(self._audits('internal_advisory_withdraw')), 1)
        with self.assertRaises(self.ias.AdminInputError):
            self.ias.update(self.db.session, advisory.id, self.admin, title='again', affected=[])

    def test_a_narrowed_range_closes_the_finding_and_the_cve_stays(self):
        advisory, _finding = self._published_with_finding()
        narrowed = [{'ecosystem': 'npm', 'package': 'left-pad', 'vulnerable_version_range': '== 0.9.0',
                     'first_patched_version': '1.0.0'}]
        with self.assertRaises(self.ias.AdminInputError):
            self.ias.update(self.db.session, advisory.id, self.admin, title='Left-pad RCE', cve=CVE,
                            affected=narrowed)
        self.ias.update(self.db.session, advisory.id, self.admin, title='Left-pad RCE', severity='High',
                        affected=narrowed)
        rows = self._intel_rows(advisory.advisory_id)
        self.assertEqual([(r.vulnerable_version_range, r.first_patched_version, r.summary) for r in rows],
                         [('== 0.9.0', '1.0.0', 'Left-pad RCE')])
        finding = self._findings()[0]
        self.assertTrue(finding.out_of_scope)
        self.assertEqual(len(self._audits('internal_advisory_update')), 1)


class FeedLeavesInternalRowsTest(_Base):

    def test_the_feed_ingest_and_its_withdrawal_never_touch_int_rows(self):
        from services.vuln_intel_service import _delete_withdrawn_advisories, _upsert_advisory_batch
        advisory = self._draft(cve=CVE)
        self.ias.publish(self.db.session, advisory.id, self.admin)
        base = {'vulnerable_version_range': '< 1.4.2', 'first_patched_version': '1.4.2', 'summary': 'feed',
                'advisory_url': None, 'source': 'github_advisory', 'advisory_id': 'GHSA-feed-0002',
                'cve': CVE, 'ecosystem': 'npm', 'package_name': 'left-pad'}
        _upsert_advisory_batch(self.db.session, [base])
        self.db.session.commit()
        _upsert_advisory_batch(self.db.session, [dict(base, vulnerable_version_range='< 1.5.0')])
        self.db.session.commit()
        self.assertEqual(len(self._intel_rows(advisory.advisory_id)), 1)
        deleted, _findings = _delete_withdrawn_advisories(self.db.session, {'GHSA-feed-0002'})
        self.db.session.commit()
        self.assertEqual(deleted, 1)
        rows = self._intel_rows()
        self.assertEqual([(r.advisory_id, r.source) for r in rows], [(advisory.advisory_id, 'internal')])


if __name__ == '__main__':
    unittest.main()
