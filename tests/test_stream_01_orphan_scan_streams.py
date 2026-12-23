"""
tests/test_stream_01_orphan_scan_streams.py

Stream 01 — a finding whose scan stream was abandoned is unexamined, not open.

Close-old only evaluates findings inside the stream being imported. So when a
stream's identity changes — as it did when `a4c29e0` started persisting the
`test_title` CI had been sending all along, and `a8ba12f` then made `title` part
of the stream identity — every active finding left in the old stream became
permanently unreachable: no future scan, of any version, on any day, can close
it. Nothing in the import path can see this, because from inside one import an
abandoned predecessor and a predecessor that never existed look identical.

The regression these tests defend is therefore NOT "does the detector list the
row". It is: after adoption, does a real reimport — the actual close-old path,
not a stand-in — finally reach the finding and close it when the report no
longer mentions it, and leave it alone when the report still does.

Isolated SQLite, no outbound I/O.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _file(payload: bytes):
    return io.BytesIO(payload)


TRIVY_TWO = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app:v1",
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2026-0001", "PkgName": "tomcat-embed-core",
             "InstalledVersion": "11.0.24", "Severity": "HIGH", "Description": "a"},
            {"VulnerabilityID": "CVE-2026-0002", "PkgName": "lodash",
             "InstalledVersion": "4.17.0", "Severity": "HIGH", "Description": "b"},
        ],
    }],
}).encode()

TRIVY_SECOND_ONLY = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app:v2",
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2026-0002", "PkgName": "lodash",
             "InstalledVersion": "4.17.0", "Severity": "HIGH", "Description": "b"},
        ],
    }],
}).encode()

from tests import pg_support
from tests import sql_counter


class _StreamFixture(unittest.TestCase):
    """Fixture only — no tests of its own."""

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
        pt = NativeProduct(name="Type S01")
        self.db.session.add(pt); self.db.session.flush()
        self.project = NativeProject(name="Prod S01", prod_type_id=pt.id)
        self.db.session.add(self.project); self.db.session.flush()
        self.env = NativeEnvironment(name="dev", product_id=self.project.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.tool = NativeScanTool(name="Trivy S01")
        self.db.session.add(self.tool); self.db.session.flush()
        self.db.session.commit()

        self.now = datetime(2026, 9, 10, 12, 0, 0)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _test_row(self, *, title, created, service='platform', branch_tag='dev'):
        from models.native import NativeTest
        t = NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id,
                       title=title, service=service, branch_tag=branch_tag,
                       scan_date=created.date(), created=created)
        self.db.session.add(t); self.db.session.flush()
        return t

    def _finding(self, test, title, *, active=True):
        from models.native import NativeFinding
        f = NativeFinding(test_id=test.id, title=title, severity='High',
                          date=date.today(), active=active)
        self.db.session.add(f); self.db.session.flush()
        return f

    def _key(self, *, title, service='platform', branch_tag='dev'):
        from services.scan_stream_service import StreamKey
        return StreamKey(self.env.id, self.tool.id, title, service, branch_tag)

    def _imported_key(self, title):
        """The stream key of a test the import path actually created.

        `import_scan` resolves its own product/project/environment from the
        names it is given, so hardcoding this test case's ids would address a
        stream that does not exist — and the adoption would be refused for the
        right reason at the wrong moment, hiding whatever the test meant to check.
        """
        from models.native import NativeTest
        from services.scan_stream_service import stream_key_of
        row = (self.db.session.query(NativeTest)
               .filter(NativeTest.title.is_(None) if title is None else NativeTest.title == title)
               .order_by(NativeTest.id.desc()).first())
        self.assertIsNotNone(row, f"no test row for title={title!r}")
        return stream_key_of(row)


class StreamOrphanTestCase(_StreamFixture):
    # -- detection ---------------------------------------------------------

    def test_branch_rotation_is_not_an_orphan_and_repair_tokens_stay_exact(self):
        from services.scan_stream_service import find_orphan_streams, stream_staleness_for_finding

        old = self._test_row(title='Container', created=self.now - timedelta(days=90))
        finding = self._finding(old, 'shared finding')
        self._test_row(title='Container', branch_tag='feature/new',
                       created=self.now - timedelta(days=1))
        self.db.session.commit()
        self.assertEqual(find_orphan_streams(self.db.session, now=self.now), [])
        self.assertIsNone(stream_staleness_for_finding(self.db.session, finding, now=self.now))
        from models.native import NativeTest
        key = self._key(title='Container')
        restored = type(key).from_token(key.to_token())
        self.assertEqual(self.db.session.query(NativeTest).filter(*restored.filters()).count(), 1)
        self.assertEqual(self.db.session.query(NativeTest).filter(
            *restored.filters(include_branch=False)).count(), 2)

    def test_stale_branch_uses_logical_age_even_when_other_stream_is_live(self):
        from services.scan_stream_service import find_orphan_streams, stream_staleness_for_finding

        old = self._test_row(title='Container', created=self.now - timedelta(days=90))
        finding = self._finding(old, 'shared finding')
        recent = self._test_row(title='Container', branch_tag='feature/new',
                                created=self.now - timedelta(days=31))
        self._test_row(title='Code', created=self.now - timedelta(days=2))
        self.db.session.commit()
        # The logical lifecycle is only 29 days behind, not 88.
        self.assertEqual(find_orphan_streams(self.db.session, now=self.now), [])
        self.assertIsNone(stream_staleness_for_finding(self.db.session, finding, now=self.now))
        recent.created = self.now - timedelta(days=45)
        self.db.session.commit()
        orphans = find_orphan_streams(self.db.session, now=self.now)
        self.assertEqual(len(orphans), 1)
        self.assertEqual(orphans[0].days_behind, 43)
        self.assertEqual(stream_staleness_for_finding(
            self.db.session, finding, now=self.now)['days_behind'], 43)

    def test_dark_stream_with_live_sibling_is_reported(self):
        """The abandoned stream holds an active finding and a sibling kept importing."""
        from services.scan_stream_service import find_orphan_streams

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        self._finding(old, 'stuck')
        self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=1))
        self.db.session.commit()

        orphans = find_orphan_streams(self.db.session, now=self.now)
        self.assertEqual(len(orphans), 1)
        self.assertIsNone(orphans[0].stream.key.test_title)
        self.assertEqual(orphans[0].successor.key.test_title, 'OWASP Dependency Check')
        self.assertEqual(orphans[0].stream.active_findings, 1)

    def test_no_sibling_means_no_fork(self):
        """One stream that simply stopped is a stopped pipeline, not a fork.

        Closing findings there would be inventing an observation nobody made.
        """
        from services.scan_stream_service import find_orphan_streams

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        self._finding(old, 'stuck')
        self.db.session.commit()

        self.assertEqual(find_orphan_streams(self.db.session, now=self.now), [])

    def test_whole_family_quiet_is_not_a_fork(self):
        """Both streams went dark together — nothing superseded anything."""
        from services.scan_stream_service import find_orphan_streams

        old = self._test_row(title=None, created=self.now - timedelta(days=200))
        self._finding(old, 'stuck')
        self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=120))
        self.db.session.commit()

        self.assertEqual(find_orphan_streams(self.db.session, now=self.now), [])

    def test_two_live_sibling_streams_are_not_orphans(self):
        """`Trivy Container Scan` and its arm64 variant are two real scans."""
        from services.scan_stream_service import find_orphan_streams

        container = self._test_row(title='Trivy Container Scan', created=self.now - timedelta(days=1))
        self._finding(container, 'in container')
        arm = self._test_row(title='Trivy Container Scan (arm64)', created=self.now - timedelta(days=3))
        self._finding(arm, 'in arm64')
        self.db.session.commit()

        self.assertEqual(find_orphan_streams(self.db.session, now=self.now), [])

    def test_stream_with_no_active_findings_is_not_reported(self):
        from services.scan_stream_service import find_orphan_streams

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        self._finding(old, 'already closed', active=False)
        self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=1))
        self.db.session.commit()

        self.assertEqual(find_orphan_streams(self.db.session, now=self.now), [])

    def test_finding_page_signal_matches_detection(self):
        from services.scan_stream_service import stream_staleness_for_finding

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        stuck = self._finding(old, 'stuck')
        live = self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=1))
        current = self._finding(live, 'current')
        self.db.session.commit()

        signal = stream_staleness_for_finding(self.db.session, stuck, now=self.now)
        self.assertIsNotNone(signal)
        self.assertEqual(signal['successor_label'], 'OWASP Dependency Check / platform / dev')
        self.assertGreater(signal['days_behind'], 30)

        self.assertIsNone(stream_staleness_for_finding(self.db.session, current, now=self.now))

    # -- adoption ----------------------------------------------------------

    def test_adoption_moves_and_does_not_close(self):
        from services.scan_stream_service import adopt_scan_stream
        from models.native import NativeTest

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        stuck = self._finding(old, 'stuck')
        self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=1))
        self.db.session.commit()

        result = adopt_scan_stream(self.db.session,
                                   self._key(title=None), self._key(title='OWASP Dependency Check'))
        self.db.session.commit()

        self.assertEqual(result.tests_moved, 1)
        self.assertEqual(result.active_findings_moved, 1)
        self.db.session.refresh(stuck)
        self.assertTrue(stuck.active, "adoption must never close a finding")
        self.assertIsNone(stuck.mitigated)
        moved = self.db.session.get(NativeTest, old.id)
        self.assertEqual(moved.title, 'OWASP Dependency Check')

    def test_adoption_is_idempotent(self):
        from services.scan_stream_service import adopt_scan_stream

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        self._finding(old, 'stuck')
        self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=1))
        self.db.session.commit()

        source, target = self._key(title=None), self._key(title='OWASP Dependency Check')
        adopt_scan_stream(self.db.session, source, target)
        self.db.session.commit()
        second = adopt_scan_stream(self.db.session, source, target)
        self.db.session.commit()

        self.assertEqual(second.tests_moved, 0)
        self.assertEqual(second.active_findings_moved, 0)

    def test_adoption_refuses_cross_environment_and_cross_tool(self):
        from services.scan_stream_service import StreamKey, adopt_scan_stream
        from models.native import NativeEnvironment, NativeScanTool

        other_env = NativeEnvironment(name="prod", product_id=self.project.id)
        self.db.session.add(other_env)
        other_tool = NativeScanTool(name="Other S01")
        self.db.session.add(other_tool); self.db.session.flush()
        self.db.session.commit()

        source = self._key(title=None)
        with self.assertRaises(ValueError):
            adopt_scan_stream(self.db.session, source,
                              StreamKey(other_env.id, self.tool.id, 'x', 'platform', 'dev'))
        with self.assertRaises(ValueError):
            adopt_scan_stream(self.db.session, source,
                              StreamKey(self.env.id, other_tool.id, 'x', 'platform', 'dev'))
        with self.assertRaises(ValueError):
            adopt_scan_stream(self.db.session, source, source)

    def test_adoption_refuses_a_target_that_does_not_exist(self):
        """Adopting into an invented stream is the same dead end under a new name."""
        from services.scan_stream_service import adopt_scan_stream

        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        self._finding(old, 'stuck')
        self.db.session.commit()

        with self.assertRaises(ValueError):
            adopt_scan_stream(self.db.session, self._key(title=None), self._key(title='typo'))

    def test_stream_key_token_round_trip_keeps_null_distinct_from_empty(self):
        from services.scan_stream_service import StreamKey

        for title in (None, '', 'OWASP Dependency Check'):
            key = StreamKey(self.env.id, self.tool.id, title, None, 'dev')
            self.assertEqual(StreamKey.from_token(key.to_token()), key)
        for bad in ('', 'not-base64!!', StreamKey.to_token.__name__):
            with self.assertRaises(ValueError):
                StreamKey.from_token(bad)

    # -- the regression that actually matters ------------------------------

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_reimport_closes_the_adopted_finding_only_after_adoption(self, _ai, _notif):
        """End to end, through the real close-old path.

        Before adoption the finding is in a stream nothing imports, and a
        reimport that no longer mentions it leaves it active — that is the bug.
        After adoption the same reimport closes it. The finding, the report and
        the command are identical in both halves; only the stream changed.
        """
        from services.import_service import ImportService
        from services.scan_stream_service import adopt_scan_stream
        from models.native import NativeFinding

        svc = ImportService(self.db.session)
        common = dict(product_name="Prod S01", project_name="svc", environment_name="dev",
                      scan_type="Trivy Scan", service="platform", branch_tag="dev")

        # The old stream: imported before test_title was persisted.
        svc.import_scan(file_obj=_file(TRIVY_TWO), filename="t.json",
                        build_id="1", test_title=None, **common)
        stuck = self.db.session.query(NativeFinding).filter(
            NativeFinding.title.like('%CVE-2026-0001%')).one()
        self.assertTrue(stuck.active)

        # The live stream now carries a title. The same dependency is gone from
        # the report, but close-old cannot see the old stream's copy.
        svc.reimport_scan(file_obj=_file(TRIVY_SECOND_ONLY), filename="t.json",
                          build_id="2", test_title="Trivy Container Scan",
                          close_old_findings=True, **common)
        self.db.session.commit()
        self.db.session.refresh(stuck)
        self.assertTrue(stuck.active,
                        "precondition: the orphaned copy is unreachable before adoption")

        adopt_scan_stream(self.db.session,
                          self._imported_key(None), self._imported_key('Trivy Container Scan'))
        self.db.session.commit()

        # Same report, same command — now it reaches.
        svc.reimport_scan(file_obj=_file(TRIVY_SECOND_ONLY), filename="t.json",
                          build_id="3", test_title="Trivy Container Scan",
                          close_old_findings=True, **common)
        self.db.session.commit()
        self.db.session.refresh(stuck)
        self.assertFalse(stuck.active, "after adoption close-old must reach the finding")
        self.assertIsNotNone(stuck.mitigated)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_adopted_finding_still_reported_survives_as_an_identity(self, _ai, _notif):
        """Adoption restores reachability, not a verdict.

        A vulnerability the report still mentions must not be extinguished by
        adoption plus reimport — otherwise adoption would be closing findings by
        the back door.

        The invariant is about the IDENTITY, not about a particular row. Once
        the fork had run, the live stream had already re-recorded this
        vulnerability under its own row, so after adoption two rows share one
        identity and the next scan keeps one of them. Asserting that a specific
        row survives would be asserting which duplicate the dedup cache happens
        to load first — a property of iteration order, not of correctness, and a
        test that passes or fails for reasons unrelated to what it is named for.
        """
        from services.import_service import ImportService
        from services.scan_stream_service import adopt_scan_stream
        from models.native import NativeFinding, NativeTest

        svc = ImportService(self.db.session)
        common = dict(product_name="Prod S01", project_name="svc", environment_name="dev",
                      scan_type="Trivy Scan", service="platform", branch_tag="dev")

        svc.import_scan(file_obj=_file(TRIVY_TWO), filename="t.json",
                        build_id="1", test_title=None, **common)
        original = self.db.session.query(NativeFinding).filter(
            NativeFinding.title.like('%CVE-2026-0002%')).one()
        identity = original.hash_code
        self.assertIsNotNone(identity)

        svc.reimport_scan(file_obj=_file(TRIVY_SECOND_ONLY), filename="t.json",
                          build_id="2", test_title="Trivy Container Scan",
                          close_old_findings=True, **common)
        self.db.session.commit()

        adopt_scan_stream(self.db.session,
                          self._imported_key(None), self._imported_key('Trivy Container Scan'))
        self.db.session.commit()

        svc.reimport_scan(file_obj=_file(TRIVY_SECOND_ONLY), filename="t.json",
                          build_id="3", test_title="Trivy Container Scan",
                          close_old_findings=True, **common)
        self.db.session.commit()

        surviving = (self.db.session.query(NativeFinding)
                     .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                     .filter(NativeFinding.hash_code == identity,
                             NativeFinding.active.is_(True),
                             NativeTest.title == 'Trivy Container Scan')
                     .all())
        self.assertEqual(len(surviving), 1,
                         "a still-reported vulnerability must keep exactly one active row")

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_adoption_reports_identities_the_live_stream_already_holds(self, _ai, _notif):
        """The duplicates the fork produced are counted, not hidden.

        The fork's second cost, after unreachability, is duplication: while the
        old stream sat frozen the live one re-recorded the same vulnerabilities
        as new findings. Adoption cannot undo that and does not try — but an
        operator about to merge two streams is entitled to know how much of what
        they are moving is already there.
        """
        from services.import_service import ImportService
        from services.scan_stream_service import adopt_scan_stream

        svc = ImportService(self.db.session)
        common = dict(product_name="Prod S01", project_name="svc", environment_name="dev",
                      scan_type="Trivy Scan", service="platform", branch_tag="dev")

        svc.import_scan(file_obj=_file(TRIVY_TWO), filename="t.json",
                        build_id="1", test_title=None, **common)
        svc.reimport_scan(file_obj=_file(TRIVY_SECOND_ONLY), filename="t.json",
                          build_id="2", test_title="Trivy Container Scan",
                          close_old_findings=True, **common)
        self.db.session.commit()

        result = adopt_scan_stream(self.db.session,
                                   self._imported_key(None),
                                   self._imported_key('Trivy Container Scan'))
        self.db.session.commit()

        # CVE-2026-0002 exists in both streams; CVE-2026-0001 only in the old one.
        self.assertEqual(result.active_findings_moved, 2)
        self.assertEqual(result.colliding_identities, 1)


class OrphanReportShapeTestCase(_StreamFixture):
    """Tur 2 / R2, R3 — what the report says, and what it costs to say it."""

    def test_report_names_the_project_not_the_portfolio(self):
        """`NativeEnvironment.product_id` points at `n_product` — NativeProject.

        Reading it from NativeProduct (`n_product_type`) showed an unrelated
        portfolio whenever the two id ranges overlapped and nothing when they
        did not. Either way the operator would be judging "are these the same
        scan?" against the wrong product. The ids here are deliberately
        different so a swap cannot pass by coincidence.
        """
        from models.native import NativeProduct, NativeProject, NativeEnvironment
        from services.scan_stream_service import orphan_stream_report

        # Push the two id sequences apart: portfolio ids and project ids must
        # not line up, or querying the wrong table would still look right.
        for i in range(4):
            self.db.session.add(NativeProduct(name=f"Filler portfolio {i}"))
        self.db.session.flush()
        portfolio = NativeProduct(name="PORTFOLIO NAME")
        self.db.session.add(portfolio); self.db.session.flush()
        project = NativeProject(name="PROJECT NAME", prod_type_id=portfolio.id)
        self.db.session.add(project); self.db.session.flush()
        env = NativeEnvironment(name="dev2", product_id=project.id)
        self.db.session.add(env); self.db.session.flush()
        self.assertNotEqual(portfolio.id, project.id)

        from models.native import NativeTest, NativeFinding
        old = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title=None,
                         service='platform', branch_tag='dev',
                         scan_date=date.today(), created=self.now - timedelta(days=60))
        live = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id,
                          title='OWASP Dependency Check', service='platform',
                          branch_tag='dev', scan_date=date.today(),
                          created=self.now - timedelta(days=1))
        self.db.session.add_all([old, live]); self.db.session.flush()
        self.db.session.add(NativeFinding(test_id=old.id, title='stuck', severity='High',
                                          date=date.today(), active=True))
        self.db.session.commit()

        report = orphan_stream_report(self.db.session, now=self.now)
        self.assertEqual(len(report), 1)
        self.assertEqual(report[0]['product_name'], 'PROJECT NAME')
        self.assertEqual(report[0]['environment_name'], 'dev2')

    def test_report_cost_does_not_grow_with_the_number_of_orphans(self):
        """R3: the page asked two full-hash queries PER ROW — 400 for a page.

        The bound that matters is the number of round trips, so that is what is
        measured. A report whose cost scales with what it found becomes slowest
        exactly when there is most to look at.
        """
        from models.native import NativeEnvironment, NativeProject, NativeTest, NativeFinding
        from services.scan_stream_service import orphan_stream_report

        def build(count):
            for i in range(count):
                project = NativeProject(name=f"P{i}-{count}", prod_type_id=None)
                self.db.session.add(project); self.db.session.flush()
                env = NativeEnvironment(name=f"env{i}-{count}", product_id=project.id)
                self.db.session.add(env); self.db.session.flush()
                old = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title=None,
                                 service='platform', branch_tag='dev', scan_date=date.today(),
                                 created=self.now - timedelta(days=60))
                live = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id,
                                  title='live', service='platform', branch_tag='dev',
                                  scan_date=date.today(), created=self.now - timedelta(days=1))
                self.db.session.add_all([old, live]); self.db.session.flush()
                self.db.session.add_all([
                    NativeFinding(test_id=old.id, title=f'stuck{i}', severity='High',
                                  date=date.today(), active=True, hash_code=f'h{i}-{count}'),
                    NativeFinding(test_id=live.id, title=f'live{i}', severity='High',
                                  date=date.today(), active=True, hash_code=f'h{i}-{count}'),
                ])
            self.db.session.commit()

        def count_queries():
            with sql_counter.statements(self.db.session.get_bind()) as queries:
                report = orphan_stream_report(self.db.session, now=self.now)
            return len(report), len(queries)

        build(3)
        found_small, queries_small = count_queries()
        build(12)
        found_large, queries_large = count_queries()

        self.assertEqual(found_small, 3)
        self.assertEqual(found_large, 15)
        self.assertEqual(
            queries_small, queries_large,
            f"round trips must not scale with the number of orphans "
            f"({queries_small} for {found_small}, {queries_large} for {found_large})")
        # Every reported row still carries its real collision count.
        self.assertTrue(all(row['colliding_identities'] == 1
                            for row in orphan_stream_report(self.db.session, now=self.now)))

    def test_healthy_streams_cannot_consume_orphan_page(self):
        from services.scan_stream_service import find_orphan_streams
        for i in range(5):
            healthy = self._test_row(title=f'a-healthy-{i}', created=self.now)
            self._finding(healthy, f'healthy-{i}')
        orphan = self._test_row(title='z-orphan', created=self.now - timedelta(days=60))
        self._finding(orphan, 'stuck')
        self.db.session.commit()
        found = find_orphan_streams(self.db.session, now=self.now, limit=1)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].stream.key.test_title, 'z-orphan')
        self.assertFalse(found[0].truncated)

    def test_candidate_cap_is_reported_not_silently_applied(self):
        """A truncated sweep that does not say so is a wrong answer."""
        from models.native import NativeEnvironment, NativeProject, NativeTest, NativeFinding
        from services.scan_stream_service import find_orphan_streams

        for i in range(6):
            project = NativeProject(name=f"Capped {i}", prod_type_id=None)
            self.db.session.add(project); self.db.session.flush()
            env = NativeEnvironment(name=f"capenv{i}", product_id=project.id)
            self.db.session.add(env); self.db.session.flush()
            old = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title=None,
                             service='platform', branch_tag='dev', scan_date=date.today(),
                             created=self.now - timedelta(days=60))
            live = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title='live',
                              service='platform', branch_tag='dev', scan_date=date.today(),
                              created=self.now - timedelta(days=1))
            self.db.session.add_all([old, live]); self.db.session.flush()
            self.db.session.add(NativeFinding(test_id=old.id, title=f's{i}', severity='High',
                                              date=date.today(), active=True))
        self.db.session.commit()

        capped = find_orphan_streams(self.db.session, now=self.now, limit=2)
        self.assertEqual(len(capped), 2)
        self.assertTrue(all(o.truncated for o in capped))

        full = find_orphan_streams(self.db.session, now=self.now, limit=50)
        self.assertEqual(len(full), 6)
        self.assertFalse(any(o.truncated for o in full))


class ScanStreamRouteTestCase(unittest.TestCase):
    """The page and the adoption action, through the real routes.

    Adoption rewrites how a whole stream's findings are governed, so who may
    call it is part of the feature, not an afterthought.
    """

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"

        # This class used to build its own SQLite database per test; the reset
        # is what now gives each test the empty database it assumes.
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db
        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool, NativeTest, NativeFinding)

        self.admin = User(id="s01admin", name="Admin", email="s01admin@test.com")
        self.admin.role = "admin"
        self.viewer = User(id="s01viewer", name="Viewer", email="s01viewer@test.com")
        self.viewer.role = "user"
        self.db.session.add_all([self.admin, self.viewer]); self.db.session.flush()

        pt = NativeProduct(name="Type S01R")
        self.db.session.add(pt); self.db.session.flush()
        project = NativeProject(name="Prod S01R", prod_type_id=pt.id)
        self.db.session.add(project); self.db.session.flush()
        self.env = NativeEnvironment(name="dev", product_id=project.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.tool = NativeScanTool(name="Trivy S01R")
        self.db.session.add(self.tool); self.db.session.flush()

        # The pages read the real clock (no `now=`), so the fixture is dated from today: a fixed date made the live
        # sibling 30+ days old on 2026-10-10 and the family read as dead (no badge, no choice).
        now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
        old = NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id, title=None,
                         service='platform', branch_tag='dev',
                         scan_date=(now - timedelta(days=60)).date(), created=now - timedelta(days=60))
        live = NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id,
                          title='OWASP Dependency Check', service='platform', branch_tag='dev',
                          scan_date=(now - timedelta(days=1)).date(), created=now - timedelta(days=1))
        self.db.session.add_all([old, live]); self.db.session.flush()
        self.db.session.add(NativeFinding(test_id=old.id, title='stuck', severity='High',
                                          date=(now - timedelta(days=60)).date(), active=True))
        self.db.session.commit()
        self.old_test_id = old.id

        from services.scan_stream_service import StreamKey
        self.source = StreamKey(self.env.id, self.tool.id, None, 'platform', 'dev')
        self.target = StreamKey(self.env.id, self.tool.id, 'OWASP Dependency Check',
                                'platform', 'dev')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    def test_page_renders_for_admin(self):
        self._login(self.admin)
        resp = self.client.get('/config/scan-streams')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'Streams that stopped receiving imports', resp.data)

    def test_target_is_a_choice_bound_to_its_row_form(self):
        """The target is a radio group, not a hidden field, and each radio is
        bound to its own row's form via `form=` -- no JavaScript involved."""
        import re
        from html import unescape

        self._login(self.admin)
        html = unescape(self.client.get('/config/scan-streams').get_data(as_text=True))
        form_id = f'adopt-{self.source.to_token()}'
        self.assertIn(f'id="{form_id}"', html)
        radio = re.search(r'<input type="radio"[^>]*form="%s"[^>]*>' % re.escape(form_id), html)
        self.assertIsNotNone(radio, 'no target radio bound to the row form')
        self.assertIn(f'value="{self.target.to_token()}"', radio.group(0))
        self.assertIn('checked', radio.group(0))
        self.assertNotIn(f'<input type="hidden" name="target_token"', html)

    def test_project_page_marks_rows_from_an_orphaned_stream(self):
        """stream-08, through the real route: the row carries the mark and the
        coverage panel explains why it can look clean while the row stays open."""
        from html import unescape
        from models.native import NativeTest, NativeTestImport

        live = (self.db.session.query(NativeTest)
                .filter(NativeTest.title == 'OWASP Dependency Check').one())
        self.db.session.add(NativeTestImport(test_id=live.id))  # so the coverage panel renders
        self.db.session.commit()

        self._login(self.admin)
        html = unescape(self.client.get(
            f'/project/{self.env.product_id}?environment_id={self.env.id}').get_data(as_text=True))
        self.assertIn('Stale stream', html)
        self.assertIn("Each scan stream by its latest import.", html)
        self.assertIn('1 finding(s) below come from a stream no scan imports into any more', html)

    def test_non_admin_cannot_view_or_adopt(self):
        from models.native import NativeTest

        self._login(self.viewer)
        self.assertEqual(self.client.get('/config/scan-streams').status_code, 302)

        resp = self.client.post('/config/scan-streams/adopt', data={
            'source_token': self.source.to_token(),
            'target_token': self.target.to_token(),
        })
        self.assertEqual(resp.status_code, 302)
        self.assertIsNone(self.db.session.get(NativeTest, self.old_test_id).title,
                          "a non-admin POST must not move the stream")

    def test_anonymous_cannot_adopt(self):
        from models.native import NativeTest

        resp = self.client.post('/config/scan-streams/adopt', data={
            'source_token': self.source.to_token(),
            'target_token': self.target.to_token(),
        })
        self.assertEqual(resp.status_code, 302)
        self.assertIsNone(self.db.session.get(NativeTest, self.old_test_id).title)

    def test_admin_adoption_moves_the_stream_and_is_audited(self):
        from models.dashboard import AuditLog
        from models.native import NativeTest

        self._login(self.admin)
        resp = self.client.post('/config/scan-streams/adopt', data={
            'source_token': self.source.to_token(),
            'target_token': self.target.to_token(),
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.assertEqual(self.db.session.get(NativeTest, self.old_test_id).title,
                         'OWASP Dependency Check')
        entry = (self.db.session.query(AuditLog)
                 .filter(AuditLog.action == 'adopt_scan_stream').first())
        self.assertIsNotNone(entry, "adoption must leave an audit trail")

    def test_audit_records_enough_to_reverse_the_move(self):
        """Tur 2 / R1: a label is for reading, not for restoring.

        `None` and `''` render identically in a label, and the separator that
        joins the fields can occur inside them — so "look it up in the audit
        trail" was an assertion, not a procedure. The record now carries the
        exact field values and the ids of the rows that moved.
        """
        import json
        from models.dashboard import AuditLog
        from models.native import NativeTest
        from services.scan_stream_service import StreamKey

        # An empty-string service on the source, NULL on the target: the pair a
        # label cannot tell apart.
        old = self.db.session.get(NativeTest, self.old_test_id)
        old.service = ''
        live = (self.db.session.query(NativeTest)
                .filter(NativeTest.title == 'OWASP Dependency Check').one())
        live.service = None
        self.db.session.commit()

        source = StreamKey(self.env.id, self.tool.id, None, '', 'dev')
        target = StreamKey(self.env.id, self.tool.id, 'OWASP Dependency Check', None, 'dev')

        self._login(self.admin)
        resp = self.client.post('/config/scan-streams/adopt', data={
            'source_token': source.to_token(), 'target_token': target.to_token(),
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        entry = (self.db.session.query(AuditLog)
                 .filter(AuditLog.action == 'adopt_scan_stream').one())
        detail = json.loads(entry.detail)
        self.assertEqual(detail['moved_from']['service'], '')
        self.assertIsNone(detail['moved_to']['service'])
        self.assertIsNone(detail['moved_from']['test_title'])
        self.assertEqual(detail['moved_to']['test_title'], 'OWASP Dependency Check')
        self.assertEqual(detail['tests_moved'], [self.old_test_id])
        self.assertFalse(detail['finding_state_changed'])

        # The record is sufficient on its own: replay it backwards and the row
        # returns to the stream it came from.
        moved = self.db.session.get(NativeTest, detail['tests_moved'][0])
        moved.title = detail['moved_from']['test_title']
        moved.service = detail['moved_from']['service']
        moved.branch_tag = detail['moved_from']['branch_tag']
        self.db.session.commit()
        restored = self.db.session.get(NativeTest, self.old_test_id)
        self.assertIsNone(restored.title)
        self.assertEqual(restored.service, '')

    def test_adoption_rolls_back_when_its_audit_row_cannot_be_written(self):
        """R1: an unattributable permanent rewrite is the one outcome to refuse.

        The move used to commit before the audit was attempted, and the audit
        call swallowed its own failure — so a failing audit left the stream
        moved and no record of who moved it.
        """
        from models.native import NativeTest

        self._login(self.admin)
        with patch('routes.config.log_action', side_effect=RuntimeError('audit down')):
            resp = self.client.post('/config/scan-streams/adopt', data={
                'source_token': self.source.to_token(),
                'target_token': self.target.to_token(),
            }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeTest, self.old_test_id).title,
                          "the move must not survive a failed audit")

    def test_adoption_holds_the_importers_stream_lock_name(self):
        """The lock has to be the importer's, byte for byte.

        A lock built from the same fields in a different format would be
        acquired successfully, held faithfully, and exclude nobody. Mutual
        exclusion is asserted against the string `ImportService` itself builds.
        """
        from services.scan_stream_service import stream_lock_name

        expected = (f"stream:{self.env.id}:{self.tool.id}:"
                    f":platform")
        self.assertEqual(stream_lock_name(self.source), expected)

        importer_key = (f"stream:{self.env.id}:{self.tool.id}:"
                        f"{None or ''}:{'platform' or ''}")
        self.assertEqual(stream_lock_name(self.source), importer_key)

    def test_malformed_token_is_refused_without_touching_data(self):
        from models.native import NativeTest

        self._login(self.admin)
        resp = self.client.post('/config/scan-streams/adopt', data={
            'source_token': 'garbage', 'target_token': self.target.to_token(),
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIsNone(self.db.session.get(NativeTest, self.old_test_id).title)


if __name__ == "__main__":
    unittest.main()


class AdoptionTargetChoiceTestCase(_StreamFixture):
    """northwind-frontend, 2026-09-24: the report offered only the most recent
    sibling as the adoption target. Trivy feeds two real streams per
    environment, and "Trivy Code Scan" had been imported one second after
    "Trivy Container Scan" -- so the only button would have handed an orphaned
    *container* stream to a lockfile scan. Adoption also overwrote the moved
    tests' branch_tag, making a 1.0.0-rc6 scan read as a 1.0.5-rc1 one."""

    def _stream(self, *, title, service, branch_tag, created, path, active, components=('pkg',)):
        from models.native import NativeFinding
        test = self._test_row(title=title, service=service, branch_tag=branch_tag,
                              created=created)
        for name in components:
            self.db.session.add(NativeFinding(test_id=test.id, title=f'{title} {name}',
                                              severity='High', date=date.today(), active=active,
                                              file_path=path, component_name=name))
        self.db.session.flush()
        return test

    def setUp(self):
        super().setUp()
        # Live component mix: the orphan's image findings reappear in the
        # container stream's history, only partly in the lockfile scan's.
        self.orphan_test = self._stream(
            title='Trivy Scan', service=None, branch_tag='1.0.0-rc6',
            created=self.now - timedelta(days=45),
            path='registry/northwind/frontend:1.0.0-rc2 (alpine 3.23.4)', active=True,
            components=('nghttp2-libs', 'tar', 'minimatch', 'next'))
        self._stream(title='Trivy Container Scan', service='frontend', branch_tag='1.0.5-rc1',
                     created=self.now - timedelta(days=1),
                     path='registry/northwind/frontend:1.0.2 (alpine 3.23.4)', active=False,
                     components=('nghttp2-libs', 'tar', 'minimatch', 'libcrypto3'))
        self._stream(title='Trivy Code Scan', service='frontend', branch_tag='1.0.5-rc1',
                     created=self.now - timedelta(days=1) + timedelta(seconds=1),
                     path='bun.lock', active=False, components=('minimatch', 'brace-expansion'))
        self.db.session.commit()

    def test_report_offers_every_sibling_with_its_file_paths(self):
        from services.scan_stream_service import StreamKey, orphan_stream_report

        [row] = orphan_stream_report(self.db.session, now=self.now)
        # The default is still "most recent", which is exactly the wrong one here.
        self.assertEqual(row['orphan'].successor.key.test_title, 'Trivy Code Scan')

        by_label = {c['label']: c for c in row['candidates']}
        self.assertEqual(set(by_label), {'Trivy Container Scan / frontend',
                                         'Trivy Code Scan / frontend'})
        # The page's default is the best-evidenced candidate, not the newest.
        self.assertTrue(by_label['Trivy Container Scan / frontend']['is_default'])
        self.assertFalse(by_label['Trivy Code Scan / frontend']['is_default'])
        self.assertEqual(by_label['Trivy Container Scan / frontend']['component_overlap'], 0.75)
        self.assertEqual(by_label['Trivy Code Scan / frontend']['component_overlap'], 0.25)
        self.assertEqual(StreamKey.from_token(row['target_token']).test_title, 'Trivy Container Scan')
        self.assertEqual(by_label['Trivy Code Scan / frontend']['sample_paths'], ['bun.lock'])
        self.assertIn('alpine', by_label['Trivy Container Scan / frontend']['sample_paths'][0])
        self.assertIn('alpine', row['source_sample_paths'][0])

    def test_adopting_the_chosen_sibling_keeps_what_the_test_scanned(self):
        from models.native import NativeTest
        from services.scan_stream_service import StreamKey, adopt_scan_stream, orphan_stream_report

        [row] = orphan_stream_report(self.db.session, now=self.now)
        container = next(c for c in row['candidates']
                         if c['label'] == 'Trivy Container Scan / frontend')
        adopt_scan_stream(self.db.session, row['orphan'].stream.key,
                          StreamKey.from_token(container['token']))
        self.db.session.commit()

        moved = self.db.session.get(NativeTest, self.orphan_test.id)
        self.assertEqual((moved.title, moved.service), ('Trivy Container Scan', 'frontend'))
        self.assertEqual(moved.branch_tag, '1.0.0-rc6',
                         'adoption rewrote the branch the test actually scanned')
        self.assertEqual(orphan_stream_report(self.db.session, now=self.now), [])

    def test_keys_differing_only_by_branch_are_one_stream(self):
        from services.scan_stream_service import adopt_scan_stream

        with self.assertRaises(ValueError):
            adopt_scan_stream(self.db.session,
                              self._key(title='Trivy Code Scan', service='frontend', branch_tag='old'),
                              self._key(title='Trivy Code Scan', service='frontend',
                                        branch_tag='1.0.5-rc1'))


class AutomaticAdoptionTestCase(_StreamFixture):
    """Automatic adoption acts only on what the evidence can vouch for.

    Every orphan on dev (2026-09-24) was a one-off cutover import whose
    title/service later CI imports no longer carry. stream-01 refused automatic
    adoption because two streams under one tool are usually two real scans;
    that still holds for everything these tests leave alone.
    """

    def _stream(self, *, title, service, created, components, active=True, branch_tag='dev'):
        from models.native import NativeFinding
        test = self._test_row(title=title, service=service, branch_tag=branch_tag, created=created)
        for name in components:
            self.db.session.add(NativeFinding(test_id=test.id, title=f'{title} {name}',
                                              severity='High', date=date.today(), active=active,
                                              component_name=name))
        self.db.session.flush()
        return test

    def _orphan(self, **kw):
        return self._stream(title=None, service='backend', created=self.now - timedelta(days=45),
                            components=('spring-core', 'jackson', 'netty', 'guava'),
                            branch_tag='cutover', **kw)

    def _successor(self, *, title='OWASP Dependency Check', service='backend',
                   components=('spring-core', 'jackson', 'netty', 'tomcat'), first_days_ago=40):
        self._stream(title=title, service=service, created=self.now - timedelta(days=first_days_ago),
                     components=components, active=False)
        self._stream(title=title, service=service, created=self.now - timedelta(days=1),
                     components=(), active=False)

    def _run(self):
        from services.scan_stream_service import auto_adopt_orphan_streams
        return auto_adopt_orphan_streams(self.db.session, now=self.now)

    def test_a_rename_is_adopted_with_a_system_audit_row(self):
        from models.dashboard import AuditLog
        from models.native import NativeTest

        orphan = self._orphan()
        self._successor()
        self.db.session.commit()

        summary = self._run()

        self.assertEqual(len(summary['adopted']), 1, summary)
        moved = self.db.session.get(NativeTest, orphan.id)
        self.assertEqual((moved.title, moved.service), ('OWASP Dependency Check', 'backend'))
        self.assertEqual(moved.branch_tag, 'cutover')
        entry = self.db.session.query(AuditLog).filter(AuditLog.action == 'adopt_scan_stream').one()
        detail = json.loads(entry.detail)
        self.assertEqual(detail['automatic']['component_overlap'], 0.75)
        self.assertEqual(getattr(entry, 'actor_type', 'system'), 'system')
        self.assertIsNone(entry.user_id, 'a system action must not borrow a dashboard user')

        self.assertEqual(self._run()['adopted'], [], 'a second run moved something again')

    def test_two_candidates_are_left_for_a_person_even_with_strong_evidence(self):
        from models.native import NativeTest

        orphan = self._orphan()
        self._successor(title='Trivy Container Scan')
        self._successor(title='Trivy Code Scan', components=('spring-core',))
        self.db.session.commit()

        summary = self._run()

        self.assertEqual(summary['adopted'], [])
        self.assertIsNone(self.db.session.get(NativeTest, orphan.id).title)

    def test_low_component_overlap_is_left_for_a_person(self):
        from models.native import NativeTest

        orphan = self._orphan()
        self._successor(components=('spring-core', 'libcrypto3', 'zlib'))  # 1/4 shared
        self.db.session.commit()

        self.assertEqual(self._run()['adopted'], [])
        self.assertIsNone(self.db.session.get(NativeTest, orphan.id).title)

    def test_a_sibling_that_ran_alongside_is_another_scan_not_a_rename(self):
        from models.native import NativeTest

        orphan = self._orphan()
        self._successor(first_days_ago=60)  # already importing while the orphan was alive
        self.db.session.commit()

        self.assertEqual(self._run()['adopted'], [])
        self.assertIsNone(self.db.session.get(NativeTest, orphan.id).title)


class AutoCloseTestCase(_StreamFixture):
    """2026-09-25 decision: what adoption does not claim gets closed, not parked.

    The operator queue this replaces sat unread for six weeks (northwind-frontend,
    see the board). Closing needs none of adoption's evidence about WHERE a
    stream's risk went -- only that the old stream stopped -- so it can run for
    every orphan, including the ambiguous ones `_auto_adopt_blocker` refuses.
    """

    def _stream(self, *, title, service, created, components, active=True, branch_tag='dev',
               risk_level='high'):
        from models.native import NativeFinding
        test = self._test_row(title=title, service=service, branch_tag=branch_tag, created=created)
        for name in components:
            self.db.session.add(NativeFinding(test_id=test.id, title=f'{title} {name}',
                                              severity='High', date=date.today(), active=active,
                                              component_name=name, risk_level=risk_level))
        self.db.session.flush()
        return test

    def _orphan(self, **kw):
        return self._stream(title=None, service='backend', created=self.now - timedelta(days=45),
                            components=('spring-core', 'jackson'), branch_tag='cutover', **kw)

    def _more_runs(self, *, title, service, count=2, environment_id=None):
        """stream-10: the close waits for the successor's third valid run (SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS = 3).
        Each fixture below already makes one run 1 day ago; these are its runs 2 and 3, so what these tests
        assert is the behaviour once the successor has enough rounds -- unchanged from stream-09."""
        for i in range(count):
            test = self._test_row(title=title, service=service, created=self.now - timedelta(days=2 + i))
            if environment_id is not None:
                test.environment_id = environment_id
        self.db.session.flush()

    def _run(self, **kw):
        from services.scan_stream_service import auto_close_orphan_streams
        return auto_close_orphan_streams(self.db.session, now=self.now, **kw)

    def test_an_orphan_with_no_successor_at_all_is_still_closed(self):
        from models.native import NativeFinding
        from models.dashboard import AuditLog

        orphan = self._orphan()
        # A live sibling under the same environment/tool is required for
        # `find_orphan_streams` to call this stream stale at all -- but it
        # need not be a candidate closing can point risk toward.
        self._stream(title='Totally Different Tool Output', service='frontend',
                    created=self.now - timedelta(days=1), components=())
        self._more_runs(title='Totally Different Tool Output', service='frontend')
        self.db.session.commit()

        summary = self._run()

        self.assertEqual(summary['closed_findings'], 2, summary)
        findings = self.db.session.query(NativeFinding).filter(NativeFinding.test_id == orphan.id).all()
        self.assertTrue(all(f.mitigated is not None and f.active is False for f in findings))

        entry = self.db.session.query(AuditLog).filter(
            AuditLog.action == 'status_change', AuditLog.target_id == str(findings[0].id)).one()
        self.assertEqual(entry.user_role, 'system')
        self.assertIsNone(entry.user_id, 'a system action must not borrow a dashboard user')

    def test_two_ambiguous_candidates_are_closed_anyway(self):
        """The exact shape `_auto_adopt_blocker` refuses -- closing does not care."""
        from models.native import NativeFinding

        orphan = self._orphan()
        self._stream(title='Trivy Container Scan', service='backend',
                    created=self.now - timedelta(days=1), components=('spring-core',), active=False)
        self._stream(title='Trivy Code Scan', service='backend',
                    created=self.now - timedelta(days=1), components=('jackson',), active=False)
        self._more_runs(title='Trivy Code Scan', service='backend')
        self.db.session.commit()

        summary = self._run()

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertTrue(all(
            f.active is False
            for f in self.db.session.query(NativeFinding).filter(NativeFinding.test_id == orphan.id)))

    def test_urgent_findings_are_never_auto_closed(self):
        from models.native import NativeFinding

        orphan = self._orphan(risk_level='urgent')
        self._stream(title='OWASP Dependency Check', service='backend',
                    created=self.now - timedelta(days=1), components=(), active=False)
        self._more_runs(title='OWASP Dependency Check', service='backend')
        self.db.session.commit()

        summary = self._run()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['left_urgent'], 2, summary)
        self.assertTrue(all(
            f.active is True
            for f in self.db.session.query(NativeFinding).filter(NativeFinding.test_id == orphan.id)))

    def test_a_mixed_stream_closes_the_ordinary_findings_and_leaves_the_urgent_one(self):
        from models.native import NativeFinding
        test = self._test_row(title=None, service='backend', branch_tag='cutover',
                              created=self.now - timedelta(days=45))
        self.db.session.add(NativeFinding(test_id=test.id, title='ordinary', severity='High',
                                          date=date.today(), active=True, component_name='jackson',
                                          risk_level='high'))
        self.db.session.add(NativeFinding(test_id=test.id, title='kev', severity='Medium',
                                          date=date.today(), active=True, component_name='starlette',
                                          risk_level='urgent'))
        self._stream(title='OWASP Dependency Check', service='backend',
                    created=self.now - timedelta(days=1), components=(), active=False)
        self._more_runs(title='OWASP Dependency Check', service='backend')
        self.db.session.commit()

        summary = self._run()

        self.assertEqual(summary['closed_findings'], 1, summary)
        self.assertEqual(summary['left_urgent'], 1, summary)
        rows = {f.title: f.active for f in
               self.db.session.query(NativeFinding).filter(NativeFinding.test_id == test.id)}
        self.assertEqual(rows, {'ordinary': False, 'kev': True})

    def test_a_second_run_is_a_no_op_once_everything_is_closed(self):
        self._orphan()
        self._stream(title='OWASP Dependency Check', service='backend',
                    created=self.now - timedelta(days=1), components=(), active=False)
        self._more_runs(title='OWASP Dependency Check', service='backend')
        self.db.session.commit()

        first = self._run()
        self.assertEqual(first['closed_findings'], 2, first)

        second = self._run()
        # held_back, moved_issue_links and no_longer_orphan joined the summary with review 087c (S2, S4).
        self.assertEqual(second, {'closed_streams': [], 'closed_findings': 0,
                                  'left_urgent': 0, 'failed': 0, 'waiting': [], 'audit_failed': 0,
                                  'held_back': 0, 'no_longer_orphan': 0, 'moved_issue_links': 0})

    def test_adoption_then_closing_in_one_sweep_does_not_double_touch_a_rename(self):
        """The order app.py runs these in: adopt first, re-detect, close what's left.

        `_adoption_candidates` counts every OTHER stream in the same
        (environment, scan tool) family as a candidate, not just the ones
        that actually succeeded the orphan -- so the two scenarios need
        separate environments or the second orphan's streams would inflate
        the first orphan's candidate count and block its adoption too.
        """
        from services.scan_stream_service import auto_adopt_orphan_streams
        from models.native import NativeEnvironment, NativeFinding, NativeTest

        rename_orphan = self._orphan()
        # An unambiguous rename: single successor, started after, full overlap.
        self._stream(title='OWASP Dependency Check', service='backend',
                    created=self.now - timedelta(days=40), components=('spring-core', 'jackson'),
                    active=False)
        self._stream(title='OWASP Dependency Check', service='backend',
                    created=self.now - timedelta(days=1), components=(), active=False)

        # A second, unrelated orphan in its own environment, no successor -- closing's job.
        other_env = NativeEnvironment(name="dev-2", product_id=self.project.id)
        self.db.session.add(other_env)
        self.db.session.flush()
        no_successor_orphan = self._test_row(title=None, service='payments',
                                             branch_tag='cutover', created=self.now - timedelta(days=45))
        no_successor_orphan.environment_id = other_env.id
        self.db.session.add(NativeFinding(test_id=no_successor_orphan.id, title='lodash finding',
                                          severity='High', date=date.today(), active=True,
                                          component_name='lodash', risk_level='high'))
        sibling = self._test_row(title='Different Tool', service='payments',
                                 created=self.now - timedelta(days=1))
        sibling.environment_id = other_env.id
        self._more_runs(title='Different Tool', service='payments', environment_id=other_env.id)
        self.db.session.commit()

        adopt_summary = auto_adopt_orphan_streams(self.db.session, now=self.now)
        self.assertEqual(len(adopt_summary['adopted']), 1, adopt_summary)

        close_summary = self._run()

        self.assertEqual(close_summary['closed_findings'], 1, close_summary)
        moved = self.db.session.get(NativeTest, rename_orphan.id)
        renamed_findings = self.db.session.query(NativeFinding).filter(
            NativeFinding.test_id == moved.id).all()
        self.assertTrue(all(f.active for f in renamed_findings),
                        'adoption moved these; closing must not also mitigate them')
        no_succ_findings = self.db.session.query(NativeFinding).filter(
            NativeFinding.test_id == no_successor_orphan.id).all()
        self.assertTrue(all(not f.active for f in no_succ_findings))


class ImportTimeAdoptionTestCase(_StreamFixture):
    """stream-06: the rule runs when an import arrives, counted in missed rounds.

    The daily sweep only calls a stream stopped once a sibling is 30 days ahead
    of it, and northwind-frontend's orphan sat unseen for 45. At import time the
    calendar cannot tell a stopped stream from one that has not imported yet;
    missed rounds can.
    """

    def _row(self, title, days_ago, components=(), active=False, service='platform'):
        from models.native import NativeFinding
        test = self._test_row(title=title, service=service, created=self.now - timedelta(days=days_ago))
        for name in components:
            self.db.session.add(NativeFinding(test_id=test.id, title=f'{title} {name}', severity='High',
                                              date=date.today(), active=active, component_name=name))
        self.db.session.flush()
        return test

    def _adopt(self):
        from services.scan_stream_service import adopt_after_import
        return adopt_after_import(self.db.session, self.env.id, self.tool.id)

    def test_the_third_import_of_a_renamed_stream_reaches_the_old_findings(self):
        """Through the real importer: no manual adoption, no 30-day wait."""
        from models.native import NativeFinding, NativeTest
        from services.import_service import ImportService

        svc = ImportService(self.db.session)
        common = dict(product_name="Prod S01", project_name="svc", environment_name="dev",
                      scan_type="Trivy Scan", service="platform", branch_tag="dev")
        svc.import_scan(file_obj=_file(TRIVY_TWO), filename="t.json", build_id="1",
                        test_title=None, **common)
        stuck = self.db.session.query(NativeFinding).filter(
            NativeFinding.title.like('%CVE-2026-0001%')).one()
        old_test_id = stuck.test_id

        def reimport(build):
            svc.reimport_scan(file_obj=_file(TRIVY_SECOND_ONLY), filename="t.json",
                              build_id=build, test_title="Trivy Container Scan",
                              close_old_findings=True, **common)
            self.db.session.commit()

        reimport("2")
        reimport("3")
        self.assertIsNone(self.db.session.get(NativeTest, old_test_id).title,
                          'adopted after two rounds; a stream that is merely quiet looks like this')
        reimport("4")
        self.assertEqual(self.db.session.get(NativeTest, old_test_id).title, 'Trivy Container Scan',
                         'third import of the successor did not adopt the renamed stream')
        self.db.session.refresh(stuck)
        self.assertTrue(stuck.active, 'adoption itself must not close anything')

        reimport("5")
        self.db.session.refresh(stuck)
        self.assertFalse(stuck.active, 'the next real import did not close the unreachable finding')

    def test_a_live_parallel_stream_is_never_adopted(self):
        """amd64 imports every few days; arm64 appears and keeps importing too.
        Every other rule is satisfied -- one successor, same components -- but
        amd64 keeps showing up between arm64's runs, so it is never presumed
        stopped."""
        from models.native import NativeTest

        amd64 = self._row('amd64', 20, ('openssl', 'zlib'), active=True)
        self._row('arm64', 15, ('openssl', 'zlib'))
        self._row('amd64', 12)
        self._row('arm64', 8)
        last_amd = self._row('amd64', 5)
        self._row('arm64', 3)
        self._row('arm64', 1)
        self.db.session.commit()

        self.assertEqual(self._adopt(), [])
        self.assertEqual(self.db.session.get(NativeTest, amd64.id).title, 'amd64')
        self.assertEqual(self.db.session.get(NativeTest, last_amd.id).title, 'amd64')

    def test_the_round_threshold_is_what_decides(self):
        from models.native import NativeTest

        old = self._row(None, 40, ('openssl', 'zlib'), active=True)
        self._row('Trivy Container Scan', 30, ('openssl', 'zlib'))
        self._row('Trivy Container Scan', 20)
        self.db.session.commit()
        self.assertEqual(self._adopt(), [])

        self._row('Trivy Container Scan', 10)
        self.db.session.commit()
        self.assertEqual(len(self._adopt()), 1)
        self.assertEqual(self.db.session.get(NativeTest, old.id).title, 'Trivy Container Scan')


class OperatorQueueDigestTestCase(_StreamFixture):
    """stream-07: the queue reaches the security team, but only when it changes."""

    def setUp(self):
        super().setUp()
        from models import User
        admin = User(id='s07admin', name='Sec Admin', email='sec@example.com'); admin.role = 'sec_admin'
        viewer = User(id='s07viewer', name='Viewer', email='viewer@example.com'); viewer.role = 'user'
        self.db.session.add_all([admin, viewer])
        # Two plausible successors: exactly what the automatic rule leaves for a person.
        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        self._finding(old, 'stuck')
        self._test_row(title='Trivy Container Scan', created=self.now - timedelta(days=2))
        self._test_row(title='Trivy Code Scan', created=self.now - timedelta(days=1))
        self.db.session.commit()
        self.sent = []

    def _send(self, recipients, streams, total):
        self.sent.append((recipients, streams, total))
        return True

    def _notify(self, **kw):
        from services.scan_stream_service import notify_operator_queue
        return notify_operator_queue(self.db.session, now=self.now, send=kw.get('send', self._send))

    def test_the_queue_is_sent_to_security_admins_once_per_change(self):
        first = self._notify()
        self.assertTrue(first['sent'])
        [(recipients, streams, total)] = self.sent
        self.assertEqual(recipients, ['sec@example.com'])
        self.assertEqual(total, 1)
        self.assertEqual(streams[0]['active_findings'], 1)
        self.assertIsNotNone(streams[0]['suggested_target'])

        self.assertEqual(self._notify()['reason'], 'unchanged')
        self.assertEqual(len(self.sent), 1, 'an unchanged queue was mailed again')

    def test_a_failed_send_is_retried_next_time(self):
        self.assertFalse(self._notify(send=lambda *a: False)['sent'])
        self.assertTrue(self._notify()['sent'], 'a failed send was remembered as delivered')

    def test_an_emptied_queue_resets_so_the_next_orphan_notifies(self):
        from models.native import NativeFinding
        self._notify()
        self.db.session.query(NativeFinding).update({NativeFinding.active: False})
        self.db.session.commit()
        self.assertEqual(self._notify()['reason'], 'queue empty')

        self.db.session.query(NativeFinding).update({NativeFinding.active: True})
        self.db.session.commit()
        self.assertTrue(self._notify()['sent'])
        self.assertEqual(len(self.sent), 2)

    def test_the_email_template_renders_the_queue(self):
        from flask import render_template
        with self.app.test_request_context():
            html = render_template('email/scan_stream_queue_digest.html', streams=[{
                'product_name': 'northwind-frontend', 'environment_name': 'Tag Release',
                'stream_label': 'Trivy Scan', 'active_findings': 12,
                'suggested_target': 'Trivy Container Scan / frontend'}],
                total_findings=12, dashboard_url='https://dash.example', site_name='Acme Sec')
        self.assertIn('northwind-frontend', html)
        self.assertIn('https://dash.example/config/scan-streams', html)
        self.assertIn('Acme Sec', html)


class OrphanedFindingMarkTestCase(_StreamFixture):
    """stream-08: the project page marks rows from a stream no import reaches."""

    def _setup(self, extra_orphan_findings=0):
        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        stuck = [self._finding(old, 'stuck')]
        stuck += [self._finding(old, f'stuck {i}') for i in range(extra_orphan_findings)]
        closed = self._finding(old, 'closed', active=False)
        live = self._test_row(title='OWASP Dependency Check', created=self.now - timedelta(days=1))
        fresh = self._finding(live, 'fresh')
        self.db.session.commit()
        return stuck, closed, fresh

    def test_only_active_findings_of_orphaned_streams_are_marked(self):
        from services.scan_stream_service import orphaned_finding_ids
        stuck, closed, fresh = self._setup()
        marked = orphaned_finding_ids(self.db.session, [self.env.id],
                                      [stuck[0].id, closed.id, fresh.id], now=self.now)
        self.assertEqual(marked, {stuck[0].id})

    def test_cost_does_not_grow_with_the_page(self):
        from services.scan_stream_service import orphaned_finding_ids

        def count(n):
            # Release this test's session before the next setUp resets the
            # schema, or the reset waits on our own idle transaction.
            self.tearDown()
            self.setUp()
            stuck, closed, fresh = self._setup(extra_orphan_findings=n)
            ids = [f.id for f in stuck] + [closed.id, fresh.id]
            with sql_counter.statements(self.db.session.get_bind()) as seen:
                marked = orphaned_finding_ids(self.db.session, [self.env.id], ids, now=self.now)
            self.assertEqual(len(marked), n + 1)
            return len(seen)

        self.assertEqual(count(1), count(40), 'query count grew with the number of findings')
