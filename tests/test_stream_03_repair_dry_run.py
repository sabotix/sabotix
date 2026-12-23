"""
tests/test_stream_03_repair_dry_run.py

Stream 03, phase A — count the right thing, in the right units, before
touching anything.

The repair itself needs its own approval. What can be produced without one is
this measurement, and a measurement is only worth an approval if four things
hold. Each has a test here that fails when it stops holding.

* **It writes nothing** — not even by accident, not even when the caller's
  session is holding unflushed changes that a stray autoflush would push out.

* **Its scope is the repair's scope.** Migration 093 does not filter on
  `active`. A forecast that did would understate a deployment. The strongest
  form of this test is not to re-read the migration's filter but to run the
  migration on the same fixture and require the same set of ids.

* **It does not mix units.** Findings and identities are different things.
  `with twin / without twin / unknown` partitions the source rows; the old
  `active_findings - colliding_identities` subtracted identities from rows and
  produced a number that described nothing.

* **It says what changes after the other repair.** Fixing component identity
  moves hashes, so the overlap between two streams after migration 093 is not
  the overlap before it. Both are reported; neither is guessed.

And one thing it still refuses to say: how many findings will close. Adoption
closes nothing; the next real scan decides, against a report that does not
exist yet.

Isolated SQLite, no outbound I/O.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support
from tests import sql_counter


class RepairDryRunTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool)
        portfolio = NativeProduct(name="Portfolio S03")
        self.db.session.add(portfolio); self.db.session.flush()
        self.product = NativeProject(name="s03-product", prod_type_id=portfolio.id)
        self.db.session.add(self.product); self.db.session.flush()
        self.env = NativeEnvironment(name="Development", product_id=self.product.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.tool = NativeScanTool(name="Dependency Check Scan")
        self.db.session.add(self.tool); self.db.session.flush()
        self.db.session.commit()

        self.now = datetime(2026, 9, 11, 12, 0, 0)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _test_row(self, *, title, created):
        from models.native import NativeTest
        t = NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id, title=title,
                       service='platform', branch_tag='dev',
                       scan_date=created.date(), created=created)
        self.db.session.add(t); self.db.session.flush()
        return t

    def _finding(self, test, title, *, hash_code=None, component=None, version='',
                 active=True, cve=None, **flags):
        from models.native import NativeFinding
        f = NativeFinding(test_id=test.id, title=title, severity='High', date=date.today(),
                          active=active, hash_code=hash_code, cve=cve,
                          component_name=component, component_version=version, **flags)
        self.db.session.add(f); self.db.session.flush()
        return f

    def _fork(self):
        """An abandoned stream and the live one that replaced it.

        The abandoned side carries one row whose identity the live stream also
        holds, one it does not, one with no identity at all, and one that is
        already closed — the shape adoption actually meets.
        """
        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        live = self._test_row(title='OWASP Dependency Check',
                              created=self.now - timedelta(days=1))
        self._finding(old, 'stuck-shared', hash_code='shared')
        self._finding(old, 'stuck-only', hash_code='only-in-old')
        self._finding(old, 'stuck-no-hash', hash_code=None)
        self._finding(old, 'stuck-closed', hash_code='closed-one', active=False,
                      risk_accepted=True)
        self._finding(live, 'live-copy', hash_code='shared')
        self.db.session.commit()
        return old, live

    def _plans(self):
        from services.scan_stream_repair_service import orphan_stream_plan
        return orphan_stream_plan(self.db.session, now=self.now)

    # -- it writes nothing -------------------------------------------------

    def test_dry_run_writes_nothing(self):
        """The one property that makes this safe to run before approval."""
        from services.scan_stream_repair_service import repair_dry_run

        self._fork()
        test = self._test_row(title='OWASP Dependency Check', created=self.now)
        self._finding(test, 'broken', component='tomcat-embed-core-11.0.24.jar')
        self.db.session.commit()

        with sql_counter.statements(self.db.session.get_bind(), kinds=('insert', 'update', 'delete')) as writes:
            report = repair_dry_run(self.db.session, now=self.now)

        self.assertEqual(writes, [], f"a dry run must issue no writes, got: {writes}")
        self.assertEqual(report.total_source_findings, 4)
        self.assertEqual(report.identity_repairable_total, 1)

    def test_pending_orm_changes_are_never_flushed_by_the_report(self):
        """An autoflush away from a write is not "writes nothing".

        The caller's session holds an unflushed new finding. Any query issued on
        THAT session would flush it first. The report runs on its own session
        and connection, so the row is still pending afterwards and never
        reached the database.
        """
        from models.native import NativeFinding
        from services.scan_stream_repair_service import repair_dry_run

        old, _ = self._fork()
        pending = NativeFinding(test_id=old.id, title='NEVER-FLUSH-ME', severity='High',
                                date=date.today(), active=True, hash_code='pending')
        self.db.session.add(pending)
        self.assertIn(pending, self.db.session.new)

        repair_dry_run(self.db.session, now=self.now)

        self.assertIn(pending, self.db.session.new,
                      "the report must not have flushed the caller's pending row")
        self.db.session.rollback()
        self.assertIsNone(
            self.db.session.query(NativeFinding).filter_by(title='NEVER-FLUSH-ME').first(),
            "the pending row must never have reached the database")

    def test_a_write_attempted_inside_the_reader_is_refused(self):
        """The guard exists so a future measurement cannot quietly gain a write."""
        from sqlalchemy import text
        from services.scan_stream_repair_service import (DryRunWriteAttempt,
                                                         read_only_session)
        self._fork()
        with read_only_session(self.db.session) as reader:
            with self.assertRaises(DryRunWriteAttempt):
                reader.execute(text("UPDATE n_finding SET title = 'x'"))

    # -- its scope is the repair's scope ------------------------------------

    def test_the_forecast_and_the_migration_repair_the_same_ids(self):
        """The strongest available check: run migration 093 and compare.

        A filter copied by eye can drift from the migration it copies. This
        asserts on behaviour — the exact set of finding ids whose component
        identity the migration rewrites — including the inactive and
        risk-accepted rows an `active`-only forecast would have missed.
        """
        from models.native import NativeFinding
        from services.migration_service import \
            _migrate_093_backfill_archive_named_components
        from services.scan_stream_repair_service import identity_repair_plan

        test = self._test_row(title='OWASP Dependency Check', created=self.now)
        active = self._finding(test, 'a', component='tomcat-embed-core-11.0.24.jar',
                               cve='CVE-1')
        inactive = self._finding(test, 'b', component='guava-31.1-jre.jar',
                                 active=False, cve='CVE-2')
        accepted = self._finding(test, 'c', component='netty-common-4.1.0.jar',
                                 active=False, risk_accepted=True, cve='CVE-3')
        false_pos = self._finding(test, 'd', component='jackson-databind-2.15.0.jar',
                                  active=True, false_p=True, cve='CVE-4')
        ambiguous = self._finding(test, 'e', component='foo-2-api-1.0.jar', cve='CVE-5')
        plain = self._finding(test, 'f', component='hono', cve='CVE-6')
        self.db.session.commit()

        forecast = identity_repair_plan(self.db.session)
        self.assertEqual(len(forecast), 1)
        predicted = set(forecast[0].repairable_ids)
        self.assertEqual(
            predicted, {active.id, inactive.id, accepted.id, false_pos.id},
            "the forecast must include inactive, risk-accepted and false-positive rows")

        before = {
            f.id: (f.component_name, f.component_version, f.hash_code)
            for f in self.db.session.query(NativeFinding).all()
        }
        _migrate_093_backfill_archive_named_components(self.app)
        self.db.session.expire_all()
        after = {
            f.id: (f.component_name, f.component_version, f.hash_code)
            for f in self.db.session.query(NativeFinding).all()
        }
        actually_changed = {i for i in before if before[i] != after[i]}

        self.assertEqual(predicted, actually_changed,
                         "the forecast and the migration must agree exactly")
        self.assertNotIn(ambiguous.id, actually_changed)
        self.assertNotIn(plain.id, actually_changed)

    def test_the_repairable_set_is_reported_by_lifecycle_without_being_summed(self):
        from services.scan_stream_repair_service import repair_dry_run

        test = self._test_row(title='OWASP Dependency Check', created=self.now)
        self._finding(test, 'a', component='tomcat-embed-core-11.0.24.jar')
        self._finding(test, 'b', component='guava-31.1-jre.jar', active=False,
                      risk_accepted=True, false_p=True)
        self.db.session.commit()

        state = repair_dry_run(self.db.session, now=self.now).identity_repairable_state
        self.assertEqual(state.total, 2)
        self.assertEqual(state.partition, {'active': 1, 'inactive': 1})
        # The same row is both risk-accepted and a false positive; these views
        # overlap and must not be added to each other or to the partition.
        self.assertEqual(state.overlapping['risk_accepted'], 1)
        self.assertEqual(state.overlapping['false_positive'], 1)
        self.assertGreater(sum(state.overlapping.values()), state.inactive)

    def test_rows_that_already_have_a_version_are_not_counted(self):
        from services.scan_stream_repair_service import identity_repair_plan

        test = self._test_row(title='OWASP Dependency Check', created=self.now)
        self._finding(test, 'healthy', component='tomcat-embed-core', version='11.0.25')
        self.db.session.commit()

        self.assertEqual(identity_repair_plan(self.db.session), [])

    # -- findings and identities are different things -----------------------

    def test_source_rows_are_partitioned_by_identity_not_subtracted(self):
        self._fork()
        plans, truncated = self._plans()

        self.assertEqual(len(plans), 1)
        plan = plans[0]
        self.assertEqual(plan.project_name, 's03-product')
        self.assertEqual(plan.environment_name, 'Development')
        self.assertFalse(truncated)

        overlap = plan.overlap
        self.assertEqual(overlap.source_active_findings, 3)
        self.assertEqual(overlap.with_twin, 1)      # 'shared'
        self.assertEqual(overlap.without_twin, 1)   # 'only-in-old'
        self.assertEqual(overlap.unknown, 1)        # no hash at all
        self.assertEqual(
            overlap.with_twin + overlap.without_twin + overlap.unknown,
            overlap.source_active_findings,
            "these three must partition the active source rows")
        self.assertEqual(overlap.source_identities, 2)
        self.assertEqual(overlap.shared_identities, 1)

    def test_adoption_moves_the_closed_rows_too_and_the_count_says_so(self):
        """A test carries every finding on it, not just the active ones."""
        self._fork()
        plan = self._plans()[0][0]

        self.assertEqual(plan.source.findings.total, 4)
        self.assertEqual(plan.source.findings.partition, {'active': 3, 'inactive': 1})
        self.assertEqual(plan.source.findings.overlapping['risk_accepted'], 1)

    def test_two_rows_sharing_one_identity_are_two_rows_and_one_identity(self):
        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        live = self._test_row(title='OWASP Dependency Check',
                              created=self.now - timedelta(days=1))
        self._finding(old, 'twin-a', hash_code='same')
        self._finding(old, 'twin-b', hash_code='same')
        self._finding(live, 'live', hash_code='same')
        self.db.session.commit()

        overlap = self._plans()[0][0].overlap
        self.assertEqual(overlap.source_active_findings, 2)
        self.assertEqual(overlap.source_identities, 1)
        self.assertEqual(overlap.with_twin, 2,
                         "both rows have a twin; the identity is still one")
        self.assertEqual(overlap.shared_identities, 1)

    def test_the_manifest_ids_are_enumerated_not_just_counted(self):
        old, _ = self._fork()
        plan = self._plans()[0][0]

        self.assertEqual(plan.test_ids, [old.id])
        self.assertEqual(len(plan.finding_ids), 4)
        self.assertFalse(plan.ids_truncated)
        # NULL and '' are different streams, so the manifest keeps the values.
        self.assertIsNone(plan.source.fields['test_title'])
        self.assertEqual(plan.target.fields['test_title'], 'OWASP Dependency Check')

    # -- what the other repair changes --------------------------------------

    def test_the_overlap_after_the_identity_repair_is_reported_separately(self):
        """Where both defects touch the same rows, the current overlap is not
        the overlap that will exist when adoption runs after a deployment."""
        from services.dedup_service import DedupService
        from services.scan_stream_repair_service import projected_hash

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        live = self._test_row(title='OWASP Dependency Check',
                              created=self.now - timedelta(days=1))
        # Same dependency, same CVE, recorded under the two shapes: the orphan
        # kept the archive filename, the live stream got it parsed properly.
        self._finding(old, 'orphaned-shape', component='tomcat-embed-core-11.0.24.jar',
                      cve='CVE-2026-66299', hash_code='stale-hash')
        live_hash = projected_hash(DedupService(self.db.session), 'tomcat-embed-core',
                                   '11.0.24', 'CVE-2026-66299')
        self._finding(live, 'live-shape', component='tomcat-embed-core',
                      version='11.0.24', cve='CVE-2026-66299', hash_code=live_hash)
        self.db.session.commit()

        plan = self._plans()[0][0]
        self.assertEqual(plan.overlap.with_twin, 0,
                         "as the data stands the two rows do not match")
        self.assertEqual(plan.projected_overlap.with_twin, 1,
                         "after migration 093 they are the same vulnerability")
        self.assertEqual(len(plan.identity_defect_finding_ids), 1,
                         "the intersection of the two defects is shown on its own")

    def test_an_unrepairable_row_keeps_its_unknown_identity_in_the_projection(self):
        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=1))
        self._finding(old, 'ambiguous', component='foo-2-api-1.0.jar', hash_code=None)
        self.db.session.commit()

        plan = self._plans()[0][0]
        self.assertEqual(plan.projected_overlap.unknown, 1,
                         "a row 093 will not repair must not acquire an invented identity")
        self.assertEqual(plan.identity_defect_finding_ids, [])

    # -- the report ---------------------------------------------------------

    def test_report_states_what_it_cannot_know(self):
        from services.scan_stream_repair_service import format_dry_run, repair_dry_run

        self._fork()
        text = format_dry_run(repair_dry_run(self.db.session, now=self.now))

        self.assertIn('s03-product', text)
        self.assertIn('WHAT THIS DOES NOT SAY', text)
        self.assertIn('Adoption closes', text)
        self.assertIn('findings and identities are different things', text)
        self.assertIn('these overlap', text)
        self.assertIn('unknown', text)
        self.assertIn("operator's judgement", text)

    def test_the_report_carries_an_aware_measurement_time(self):
        from services.scan_stream_repair_service import repair_dry_run

        report = repair_dry_run(self.db.session)
        self.assertIsNotNone(report.measured_at.tzinfo,
                             "a naive timestamp cannot be compared with the data's")
        self.assertEqual(report.measured_at.utcoffset(), timezone.utc.utcoffset(None))

    def test_empty_database_produces_an_empty_report_not_an_error(self):
        from services.scan_stream_repair_service import format_dry_run, repair_dry_run

        report = repair_dry_run(self.db.session, now=self.now)
        self.assertEqual(report.total_source_findings, 0)
        self.assertIn('none', format_dry_run(report))

    def test_the_document_is_checksummable_and_stable(self):
        from services.scan_stream_repair_service import (document_checksum,
                                                         dry_run_document,
                                                         repair_dry_run)
        self._fork()
        first = dry_run_document(repair_dry_run(self.db.session, now=self.now))
        second = dry_run_document(repair_dry_run(self.db.session, now=self.now))
        self.assertEqual(document_checksum(first), document_checksum(second))

    # -- R4 (rework): the identity comparison is bounded, and says so -------

    def test_the_identity_comparison_is_bounded_and_reports_its_own_truncation(self):
        """`_identity_rows` used to `.all()` every active row of both streams,
        unbounded by `id_cap` unlike every other pull in this module. With the
        cap lowered below the fixture's row count, the comparison must say it
        is partial rather than presenting a silently-incomplete count as exact.
        """
        from services.scan_stream_repair_service import orphan_stream_plan

        old, live = self._fork()
        # Six more active, distinctly-hashed rows on the source side, so the
        # stream carries 8 active findings in total -- comfortably past a cap
        # of 3.
        for i in range(6):
            self._finding(old, f'extra-{i}', hash_code=f'extra-hash-{i}')
        self.db.session.commit()

        plans, _ = orphan_stream_plan(self.db.session, now=self.now, id_cap=3)
        plan = plans[0]
        self.assertTrue(plan.overlap_truncated)
        self.assertTrue(plan.overlap.truncated)
        self.assertTrue(plan.projected_overlap.truncated)
        # The counts themselves are for a capped subset, not the whole stream —
        # asserting they are SMALLER than the true total is exactly what "the
        # count is partial" means, not a bug to paper over.
        self.assertLessEqual(plan.overlap.source_active_findings, 3)

    def test_below_the_cap_nothing_is_reported_as_truncated(self):
        from services.scan_stream_repair_service import orphan_stream_plan

        self._fork()
        plans, _ = orphan_stream_plan(self.db.session, now=self.now, id_cap=1000)
        self.assertFalse(plans[0].overlap_truncated)
        self.assertFalse(plans[0].overlap.truncated)

    def test_a_truncated_overlap_is_flagged_in_the_report_and_the_manifest(self):
        from services.scan_stream_repair_service import (dry_run_document,
                                                         format_dry_run,
                                                         repair_dry_run)
        from services.scan_stream_repair_plan import build_manifest, manifest_summary

        old, live = self._fork()
        for i in range(6):
            self._finding(old, f'extra-{i}', hash_code=f'extra-hash-{i}')
        self.db.session.commit()

        report = repair_dry_run(self.db.session, now=self.now, id_cap=3)
        text = format_dry_run(report)
        self.assertIn('PARTIAL', text)

        document = dry_run_document(report)
        self.assertTrue(document['orphan_streams'][0]['overlap_truncated'])
        self.assertTrue(document['orphan_streams'][0]['overlap']['truncated'])

        manifest = build_manifest(document)
        self.assertIn('PARTIAL', manifest_summary(manifest))


if __name__ == "__main__":
    unittest.main()
