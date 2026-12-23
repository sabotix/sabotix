"""
tests/test_stream_02_depcheck_component_identity.py

Stream 02 — a component name with the version baked into it is a broken identity.

Dependency-Check's dedup identity is component_name + component_version + cve.
When the parser leaves a name like `tomcat-embed-core-11.0.24.jar` with an empty
version, that row can never match the same dependency parsed any other way: the
upgraded copy is recorded as a brand-new finding and the old one is never
closed, for as long as the row exists.

Migration 046 was written to repair exactly this class, but its filter
(`component_name LIKE '%:%'`) only ever saw the `name:version` shape. The
archive-filename shape has no colon and was never touched — 183 active findings
across 28 components on the dev environment, measured 2026-09-10.

Two things these tests insist on, because their absence is what made 046 a
half-repair:

* the parser and the migration must split names with the SAME function, or the
  migration writes identities the parser can never reproduce;
* repairing the columns without recomputing `hash_code` looks like a repair and
  behaves like the bug, so the proof is a successful DEDUP MATCH, not a column
  comparison.

Isolated SQLite, no outbound I/O.
"""
import io
import json
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class ArchiveNameSplitTestCase(unittest.TestCase):
    """The shared rule, on the shapes Dependency-Check actually emits."""

    def test_maven_archive_names(self):
        from services.parsers.base import split_archive_name
        cases = {
            'tomcat-embed-core-11.0.24.jar': ('tomcat-embed-core', '11.0.24'),
            'log4j-api-2.17.1.jar': ('log4j-api', '2.17.1'),
            'commons-lang3-3.12.0.jar': ('commons-lang3', '3.12.0'),
            'mysql-connector-java-8.0.33.jar': ('mysql-connector-java', '8.0.33'),
            'bcprov-jdk15on-1.70.jar': ('bcprov-jdk15on', '1.70'),
            'junit-4.jar': ('junit', '4'),
            'spring-web-6.1.2.war': ('spring-web', '6.1.2'),
        }
        for file_name, expected in cases.items():
            with self.subTest(file_name=file_name):
                self.assertEqual(split_archive_name(file_name), expected)

    def test_qualifier_stays_with_the_version(self):
        """`guava-31.1-jre` is guava 31.1-jre, not guava-31.1 with a 'jre'."""
        from services.parsers.base import split_archive_name
        self.assertEqual(split_archive_name('guava-31.1-jre.jar'), ('guava', '31.1-jre'))
        self.assertEqual(split_archive_name('some-lib-1.0.0-SNAPSHOT.jar'),
                         ('some-lib', '1.0.0-SNAPSHOT'))
        self.assertEqual(
            split_archive_name('netty-transport-native-epoll-4.1.100.Final.jar'),
            ('netty-transport-native-epoll', '4.1.100.Final'))

    def test_a_digit_leading_name_segment_is_not_a_version(self):
        """`3d` starts with a digit and belongs to the NAME.

        A rule that only asked "does this segment start with a digit" would
        split here and invent `foo` / `3d-renderer-1.0` — a fabricated identity,
        which is worse than the absent one it replaced.
        """
        from services.parsers.base import split_archive_name
        self.assertEqual(split_archive_name('foo-3d-renderer-1.0.jar'),
                         ('foo-3d-renderer', '1.0'))

    def test_names_with_no_version_are_left_alone(self):
        from services.parsers.base import split_archive_name
        for file_name in ('hono', 'reportlab:4.5.1', 'noversion.jar', 'app.war',
                          'plain-name.jar', ''):
            with self.subTest(file_name=file_name):
                self.assertEqual(split_archive_name(file_name), (file_name, ''))

    def test_two_candidate_split_points_are_refused_not_preferred(self):
        """Tur 2 / R1: the filename does not always contain the answer.

        `foo-2-api-1.0.jar` is `foo` at `2-api-1.0` or `foo-2-api` at `1.0`, and
        nothing in the name decides between them — `log4j-1.2-api-2.17.1.jar` is
        a real artifact of exactly this shape. Preferring the first candidate
        would fabricate an identity and, because migration 093 rewrites
        `component_name` and `hash_code` with this same function, persist the
        fabrication over data that was merely incomplete before.
        """
        from services.parsers.base import split_archive_name
        for file_name in ('foo-2-api-1.0.jar', 'log4j-1.2-api-2.17.1.jar',
                          'lib-2-core-3.4.jar'):
            with self.subTest(file_name=file_name):
                self.assertEqual(split_archive_name(file_name), (file_name, ''))

    def test_a_single_candidate_is_still_resolved(self):
        """Refusing ambiguity must not turn into refusing everything."""
        from services.parsers.base import split_archive_name
        for file_name, expected in (
            ('tomcat-embed-core-11.0.24.jar', ('tomcat-embed-core', '11.0.24')),
            ('httpclient5-5.2.1.jar', ('httpclient5', '5.2.1')),
            ('bcprov-jdk15on-1.70.jar', ('bcprov-jdk15on', '1.70')),
            ('spring-boot-starter-web-3.2.0.jar', ('spring-boot-starter-web', '3.2.0')),
        ):
            with self.subTest(file_name=file_name):
                self.assertEqual(split_archive_name(file_name), expected)


class ParserComponentIdentityTestCase(unittest.TestCase):

    def _parse(self, payload: dict):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        return DependencyCheckParser().parse(io.BytesIO(json.dumps(payload).encode()), 'dc.json')

    @staticmethod
    def _dep(file_name, *, packages=None):
        entry = {'fileName': file_name, 'filePath': f'/m2/{file_name}',
                 'vulnerabilities': [{'name': 'CVE-2026-0001', 'severity': 'HIGH',
                                      'description': 'x'}]}
        if packages:
            entry['packages'] = packages
        return entry

    def test_purl_still_wins(self):
        """Regression: the PURL path is the accurate one and must not change."""
        findings = self._parse({'dependencies': [self._dep(
            'tomcat-embed-core-11.0.25.jar',
            packages=[{'id': 'pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@11.0.25'}])]})
        self.assertEqual(findings[0].component_name, 'tomcat-embed-core')
        self.assertEqual(findings[0].component_version, '11.0.25')

    def test_colon_fallback_still_works(self):
        """Regression: the shape migration 046 handled."""
        findings = self._parse({'dependencies': [self._dep('reportlab:4.5.1')]})
        self.assertEqual(findings[0].component_name, 'reportlab')
        self.assertEqual(findings[0].component_version, '4.5.1')

    def test_archive_name_without_purl_is_now_split(self):
        findings = self._parse({'dependencies': [self._dep('tomcat-embed-core-11.0.24.jar')]})
        self.assertEqual(findings[0].component_name, 'tomcat-embed-core')
        self.assertEqual(findings[0].component_version, '11.0.24')

    def test_unparseable_name_keeps_todays_behaviour(self):
        findings = self._parse({'dependencies': [self._dep('hono')]})
        self.assertEqual(findings[0].component_name, 'hono')
        self.assertEqual(findings[0].component_version, '')

    def test_unresolved_versions_are_counted(self):
        """Silence is what let the previous instance of this run for a month."""
        from services.parsers.owasp_dep_check import DependencyCheckParser
        parser = DependencyCheckParser()
        parser.parse(io.BytesIO(json.dumps({'dependencies': [
            self._dep('hono'), self._dep('mystery'),
            self._dep('tomcat-embed-core-11.0.24.jar'),
        ]}).encode()), 'dc.json')
        self.assertEqual(parser._unresolved_versions, 2)


class Migration093TestCase(unittest.TestCase):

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
                                   NativeScanTool, NativeTest)
        pt = NativeProduct(name="Type S02")
        self.db.session.add(pt); self.db.session.flush()
        project = NativeProject(name="Prod S02", prod_type_id=pt.id)
        self.db.session.add(project); self.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=project.id)
        self.db.session.add(env); self.db.session.flush()
        self.tool = NativeScanTool(name="Dependency Check Scan")
        self.db.session.add(self.tool); self.db.session.flush()
        self.test = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id,
                               title='OWASP Dependency Check', service='platform',
                               branch_tag='dev', scan_date=date.today())
        self.db.session.add(self.test); self.db.session.flush()
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, component_name, version='', cve='CVE-2026-0001', hash_code='stale'):
        from models.native import NativeFinding
        f = NativeFinding(test_id=self.test.id, title=f'{component_name} - {cve}',
                          severity='High', date=date.today(), active=True,
                          component_name=component_name, component_version=version,
                          cve=cve, hash_code=hash_code)
        self.db.session.add(f); self.db.session.flush()
        return f

    def _run(self):
        from services.migration_service import _migrate_093_backfill_archive_named_components
        _migrate_093_backfill_archive_named_components(self.app)

    def test_archive_named_rows_are_split(self):
        broken = self._finding('tomcat-embed-core-11.0.24.jar')
        self.db.session.commit()

        self._run()
        self.db.session.refresh(broken)
        self.assertEqual(broken.component_name, 'tomcat-embed-core')
        self.assertEqual(broken.component_version, '11.0.24')

    def test_hash_is_recomputed_not_just_the_columns(self):
        """046's omission, which would have made this repair cosmetic."""
        from services.dedup_service import DedupService

        broken = self._finding('tomcat-embed-core-11.0.24.jar', hash_code='stale')
        self.db.session.commit()

        self._run()
        self.db.session.refresh(broken)
        self.assertNotEqual(broken.hash_code, 'stale')
        self.assertEqual(broken.hash_code,
                         DedupService(self.db.session).compute_hash(broken, 'Dependency Check Scan'))
        self.assertEqual(broken.hash_algorithm, DedupService.HASH_ALGORITHM_VERSION)

    def test_repaired_row_now_matches_the_same_dependency_from_a_new_scan(self):
        """The regression, stated as dedup rather than as column values.

        This is what the whole migration is for: after the repair, a scan of the
        same dependency must resolve to the SAME identity, so reimport can match
        it and close-old can reach it.
        """
        from services.dedup_service import DedupService
        from services.parsers.owasp_dep_check import DependencyCheckParser

        broken = self._finding('tomcat-embed-core-11.0.24.jar')
        self.db.session.commit()

        self._run()
        self.db.session.refresh(broken)

        parsed = DependencyCheckParser().parse(io.BytesIO(json.dumps({'dependencies': [{
            'fileName': 'tomcat-embed-core-11.0.24.jar',
            'filePath': '/m2/tomcat-embed-core-11.0.24.jar',
            'vulnerabilities': [{'name': 'CVE-2026-0001', 'severity': 'HIGH', 'description': 'x'}],
        }]}).encode()), 'dc.json')[0]
        incoming_hash = DedupService(self.db.session).compute_hash(parsed, 'Dependency Check Scan')

        self.assertEqual(broken.hash_code, incoming_hash,
                         "a repaired row must be reachable by the parser that produced its shape")

    def test_rows_with_a_version_are_untouched(self):
        healthy = self._finding('tomcat-embed-core', version='11.0.25', hash_code='keep')
        self.db.session.commit()

        self._run()
        self.db.session.refresh(healthy)
        self.assertEqual(healthy.component_name, 'tomcat-embed-core')
        self.assertEqual(healthy.component_version, '11.0.25')
        self.assertEqual(healthy.hash_code, 'keep')

    def test_unparseable_rows_are_left_rather_than_guessed(self):
        mystery = self._finding('hono', hash_code='keep')
        self.db.session.commit()

        self._run()
        self.db.session.refresh(mystery)
        self.assertEqual(mystery.component_name, 'hono')
        self.assertEqual(mystery.component_version, '')
        self.assertEqual(mystery.hash_code, 'keep')

    def test_migration_is_idempotent(self):
        broken = self._finding('tomcat-embed-core-11.0.24.jar')
        self.db.session.commit()

        self._run()
        self.db.session.refresh(broken)
        first = (broken.component_name, broken.component_version, broken.hash_code)

        self._run()
        self.db.session.refresh(broken)
        self.assertEqual((broken.component_name, broken.component_version, broken.hash_code), first)

    def test_every_row_in_a_multi_batch_run_is_repaired(self):
        """A cursor, not an offset.

        Each repaired row stops matching the migration's own filter, so an
        offset-paged loop would step over everything it just fixed and leave a
        growing tail of unrepaired rows behind — passing silently, because the
        rows it skipped are exactly the ones it no longer selects.
        """
        from models.native import NativeFinding

        for i in range(1200):
            self._finding(f'lib{i}-1.0.{i}.jar', cve=f'CVE-2026-{i:04d}', hash_code=f'stale{i}')
        self.db.session.commit()

        self._run()

        remaining = (self.db.session.query(NativeFinding)
                     .filter(NativeFinding.component_name.like('%.jar'))
                     .count())
        self.assertEqual(remaining, 0, "no archive-named row may survive the sweep")


class Migration093CollisionTestCase(Migration093TestCase):
    """Tur 2 / R2 — the collision claim, with a fixture behind it.

    The previous delivery ticked the collision box with no test for it. What has
    to hold: repairing two rows in one stream into the same identity is
    REPORTED, changes no finding state, and is not confused with the same
    identity appearing in a different stream, which is not a collision at all.
    """

    def _healthy(self, component_name, version, cve='CVE-2026-0001', test=None):
        """A row as the CURRENT parser would have written it.

        Its hash must be the real computed one, not a placeholder: the collision
        check compares identities, and a fixture that hands the live row an
        invented hash would report no collision for the reason the test itself
        introduced.
        """
        from services.dedup_service import DedupService
        row = self._finding(component_name, version=version, cve=cve)
        if test is not None:
            row.test_id = test.id
        row.hash_code = DedupService(self.db.session).compute_hash(row, 'Dependency Check Scan')
        self.db.session.flush()
        return row

    def _second_stream_test(self):
        from models.native import NativeTest
        other = NativeTest(environment_id=self.test.environment_id,
                           scan_tool_id=self.tool.id, title='Other Stream',
                           service='platform', branch_tag='dev', scan_date=date.today())
        self.db.session.add(other); self.db.session.flush()
        return other

    def test_same_stream_collision_is_counted_and_logged(self):
        from models.native import NativeFinding

        # Two rows, one already correct and one archive-named, that repair to
        # the same identity — exactly what the stream fork produced.
        self._healthy('tomcat-embed-core', '11.0.24')
        self._finding('tomcat-embed-core-11.0.24.jar')
        self.db.session.commit()

        with self.assertLogs('services.migration_service', level='WARNING') as captured:
            self._run()
        self.assertTrue(
            any('active more than once' in line for line in captured.output),
            f"the collision must be reported, got: {captured.output}")

        hashes = [f.hash_code for f in self.db.session.query(NativeFinding).all()]
        self.assertEqual(len(set(hashes)), 1, "both rows now carry one identity")

    def test_collision_changes_no_finding_state(self):
        """Counting is not deciding.

        Which of two rows for one vulnerability survives is a scan's decision.
        A migration that closed or demoted one would be asserting an observation
        no scanner made — and if the demoted row carried a risk acceptance, it
        would move real risk out of sight as a side effect of a schema change.
        """
        from models.native import NativeFinding

        keeper = self._healthy('tomcat-embed-core', '11.0.24')
        keeper.risk_accepted = True
        repaired = self._finding('tomcat-embed-core-11.0.24.jar')
        repaired.false_p = False
        self.db.session.commit()
        before = {
            f.id: (f.active, f.false_p, f.risk_accepted, f.duplicate, f.mitigated)
            for f in self.db.session.query(NativeFinding).all()
        }

        with self.assertLogs('services.migration_service', level='WARNING'):
            self._run()

        after = {
            f.id: (f.active, f.false_p, f.risk_accepted, f.duplicate, f.mitigated)
            for f in self.db.session.query(NativeFinding).all()
        }
        self.assertEqual(before, after)

    def test_the_same_identity_in_a_different_stream_is_not_a_collision(self):
        """Two streams holding one identity is the normal state of a fork.

        It only becomes a duplicate when both live in the same stream, so
        counting across streams would report a problem that is not there and
        push an operator toward a merge nobody asked for.
        """
        from models.native import NativeFinding

        other = self._second_stream_test()
        self._finding('tomcat-embed-core-11.0.24.jar')
        self._healthy('tomcat-embed-core', '11.0.24', test=other)
        self.db.session.commit()

        with self.assertNoLogs('services.migration_service', level='WARNING'):
            self._run()


class Migration093DedupProofTestCase(unittest.TestCase):
    """The acceptance criterion, stated as reimport rather than as columns.

    A repaired row that a new scan still cannot match is not repaired. Column
    equality cannot show that; only running the real import path can, because
    that is what has to find the row.
    """

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"

        # This class used to build its own SQLite database per test; the reset
        # is what now gives each test the empty database it assumes.
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def _report(deps):
        return io.BytesIO(json.dumps({'dependencies': [
            {'fileName': name, 'filePath': f'/m2/{name}',
             'vulnerabilities': [{'name': 'CVE-2026-0001', 'severity': 'HIGH',
                                  'description': 'x'}]}
            for name in deps
        ]}).encode())

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_repaired_row_is_matched_by_a_real_reimport(self, _ai, _notif):
        from models.native import NativeFinding
        from services.import_service import ImportService
        from services.migration_service import _migrate_093_backfill_archive_named_components

        svc = ImportService(self.db.session)
        common = dict(product_name="Prod S02D", project_name="svc", environment_name="dev",
                      scan_type="Dependency Check Scan", service="platform", branch_tag="dev",
                      test_title="OWASP Dependency Check")

        svc.import_scan(file_obj=self._report(['tomcat-embed-core-11.0.24.jar']),
                        filename="dc.json", build_id="1", **common)
        self.db.session.commit()

        # Put the row back into the broken shape this migration exists to
        # repair, so the fix is proved against the real defect rather than
        # against a row that was already healthy.
        row = self.db.session.query(NativeFinding).one()
        row.component_name = 'tomcat-embed-core-11.0.24.jar'
        row.component_version = ''
        row.hash_code = 'stale-legacy-hash'
        self.db.session.commit()
        original_id = row.id

        _migrate_093_backfill_archive_named_components(self.app)

        svc.reimport_scan(file_obj=self._report(['tomcat-embed-core-11.0.24.jar']),
                          filename="dc.json", build_id="2", close_old_findings=True, **common)
        self.db.session.commit()

        rows = self.db.session.query(NativeFinding).all()
        self.assertEqual(len(rows), 1,
                         "the reimport must MATCH the repaired row, not record a second one")
        self.assertEqual(rows[0].id, original_id)
        self.assertTrue(rows[0].active)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_repaired_row_can_finally_be_closed(self, _ai, _notif):
        """Matching is the means; being closable when the dependency is gone is the point."""
        from models.native import NativeFinding
        from services.import_service import ImportService
        from services.migration_service import _migrate_093_backfill_archive_named_components

        svc = ImportService(self.db.session)
        common = dict(product_name="Prod S02D", project_name="svc", environment_name="dev",
                      scan_type="Dependency Check Scan", service="platform", branch_tag="dev",
                      test_title="OWASP Dependency Check")

        svc.import_scan(file_obj=self._report(['tomcat-embed-core-11.0.24.jar', 'lodash-4.17.0.jar']),
                        filename="dc.json", build_id="1", **common)
        self.db.session.commit()

        stuck = (self.db.session.query(NativeFinding)
                 .filter(NativeFinding.title.like('tomcat%')).one())
        stuck.component_name = 'tomcat-embed-core-11.0.24.jar'
        stuck.component_version = ''
        stuck.hash_code = 'stale-legacy-hash'
        self.db.session.commit()

        _migrate_093_backfill_archive_named_components(self.app)

        # The upgraded build no longer reports tomcat at all.
        svc.reimport_scan(file_obj=self._report(['lodash-4.17.0.jar']),
                          filename="dc.json", build_id="2", close_old_findings=True, **common)
        self.db.session.commit()

        self.db.session.refresh(stuck)
        self.assertFalse(stuck.active)
        self.assertIsNotNone(stuck.mitigated)


if __name__ == "__main__":
    unittest.main()
