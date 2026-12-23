"""
CVP-03: `n_cve_source_record` (one row per CVE and source) and its merge.

Pins the merge rules (CVP-00 decision 6: NVD first; ties by recency then
source name; every CVSS kept; references de-duplicated by URL; CWE union),
the upsert (a key the record lacks keeps the stored value, one it sent, empty or not, replaces it; a batch may repeat a
key; only scanner, feed and advisory sources may write), two concurrent
writers of one key, migration 136 running twice without touching an existing
row, the rule that a manual or edited finding never writes a source record,
and the CVE page reading the merged record.
"""
import os
import sys
import threading
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

CVE = "CVE-2026-59822"
T0 = datetime(2026, 9, 1, 12, 0)


def row(source, **kw):
    base = {'cve': CVE, 'source': source, 'updated_at': T0, 'seen_at': T0}
    base.update(kw)
    return base


class MergeTest(unittest.TestCase):
    """Pure: no database."""

    def merge(self, rows):
        from services.cve_record_service import merge
        return merge(CVE, rows)

    def test_description_priority_is_nvd_then_ghsa_then_advisory_then_scanner(self):
        rows = [row('trivy', description="scanner text"),
                row('advisory:PYSEC-2026-1', description="pysec text"),
                row('advisory:GHSA-aaaa-bbbb-cccc', description="ghsa text"),
                row('dependency_check', description="nvd text", extra={'description_provider': 'nvd'})]
        rec = self.merge(rows)
        self.assertEqual((rec.description.value, rec.description.source), ("nvd text", 'dependency_check'))
        self.assertEqual([t.value for t in rec.texts], ["nvd text", "ghsa text", "pysec text", "scanner text"])
        rec = self.merge(rows[:3])
        self.assertEqual(rec.description.value, "ghsa text")
        rec = self.merge(rows[:2])
        self.assertEqual(rec.description.value, "pysec text")

    def test_title_priority_is_kev_then_ghsa_then_other_advisories(self):
        rows = [row('advisory:PYSEC-2026-1', title="pysec"), row('advisory:GHSA-aaaa-bbbb-cccc', title="ghsa")]
        self.assertEqual(self.merge(rows).title.value, "ghsa")
        self.assertEqual(self.merge(rows + [row('kev', title="KEV name")]).title.value, "KEV name")

    def test_a_tie_goes_to_the_newest_then_to_the_source_name(self):
        older = row('trivy', description="older", updated_at=T0)
        newer = row('dependency_check', description="newer", updated_at=T0 + timedelta(days=1))
        self.assertEqual(self.merge([older, newer]).description.value, "newer")
        a = row('advisory:GHSA-aaaa-aaaa-aaaa', title="A")
        b = row('advisory:GHSA-bbbb-bbbb-bbbb', title="B")
        self.assertEqual(self.merge([b, a]).title.value, "A")
        self.assertEqual(self.merge([a, b]).title.value, "A")

    def test_missing_fields_stay_missing(self):
        rec = self.merge([row('advisory:GHSA-aaaa-bbbb-cccc', title="t")])
        self.assertIsNone(rec.description)
        self.assertIsNone(rec.published_at)
        self.assertEqual((rec.cvss, rec.cwe_ids, rec.references, rec.texts), ([], [], [], []))
        self.assertTrue(self.merge([]).empty)

    def test_every_cvss_is_kept_and_nvds_highest_version_is_primary(self):
        rows = [row('trivy', cvss=[{'version': '3.1', 'score': 8.2, 'vector': 'CVSS:3.1/AV:N', 'provider': 'nvd'},
                                   {'version': '3.1', 'score': 7.5, 'vector': 'CVSS:3.1/AV:L', 'provider': 'redhat'}]),
                row('advisory:GHSA-aaaa-bbbb-cccc',
                    cvss=[{'version': '4.0', 'score': 8.8, 'vector': 'CVSS:4.0/AV:N', 'provider': 'ghsa'}]),
                row('dependency_check', cvss=[{'version': '3.1', 'score': 8.2, 'vector': 'CVSS:3.1/AV:N',
                                               'provider': 'NVD'}])]
        cvss = self.merge(rows).cvss
        self.assertEqual(len(cvss), 3)                    # the NVD 3.1 vector reported twice counts once
        self.assertTrue(cvss[0].primary)
        self.assertEqual((cvss[0].provider.lower(), cvss[0].version), ('nvd', '3.1'))
        self.assertEqual(sum(c.primary for c in cvss), 1)

    def test_one_vector_from_two_sources_keeps_the_scored_nvd_entry(self):
        """CVP-07: a feed's vector-only GHSA entry must not hide the scanner's scored NVD entry for the same vector."""
        vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H'
        rows = [row('advisory:GHSA-aaaa-bbbb-cccc', cvss=[{'version': '3.1', 'score': None, 'vector': vector,
                                                           'provider': 'ghsa'}]),
                row('dependency_check', cvss=[{'version': '3.1', 'score': 7.5, 'vector': vector, 'provider': 'nvd'}])]
        cvss = self.merge(rows).cvss
        self.assertEqual(len(cvss), 1)
        self.assertEqual((cvss[0].score, cvss[0].provider, cvss[0].primary), (7.5, 'nvd', True))

    def test_references_are_deduplicated_by_url_and_keep_every_source(self):
        rows = [row('trivy', reference_links=[{'url': 'https://x.test/a'}, {'url': 'javascript:alert(1)'}]),
                row('advisory:GHSA-aaaa-bbbb-cccc',
                    reference_links=[{'url': 'https://x.test/a', 'type': 'FIX'}, {'url': 'https://x.test/b', 'type': 'WEB'}]),
                row('dependency_check', reference_links=[{'url': 'https://x.test/a', 'tags': ['Patch']}])]
        refs = {r.url: r for r in self.merge(rows).references}
        self.assertEqual(set(refs), {'https://x.test/a', 'https://x.test/b'})
        self.assertEqual(refs['https://x.test/a'].type, 'FIX')
        self.assertEqual(refs['https://x.test/a'].tags, ['Patch'])
        self.assertEqual(sorted(refs['https://x.test/a'].sources),
                         ['advisory:GHSA-aaaa-bbbb-cccc', 'dependency_check', 'trivy'])

    def test_cwe_ids_are_a_union(self):
        rows = [row('trivy', cwe_ids=['CWE-287']), row('advisory:GHSA-aaaa-bbbb-cccc', cwe_ids=['CWE-306', 'CWE-287']),
                row('kev', cwe_ids=['NVD-CWE-noinfo'])]
        self.assertEqual(self.merge(rows).cwe_ids,
                         [('CWE-287', ['advisory:GHSA-aaaa-bbbb-cccc', 'trivy']), ('CWE-306', ['advisory:GHSA-aaaa-bbbb-cccc'])])

    def test_only_scanner_feed_and_advisory_sources_are_writable(self):
        from services.cve_record_service import is_writable_source
        for ok in ('trivy', 'dependency_check', 'kev', 'advisory:GHSA-aaaa-bbbb-cccc'):
            self.assertTrue(is_writable_source(ok), ok)
        for bad in ('legacy_finding', 'manual', 'finding', 'universal', 'advisory:', '', None):
            self.assertFalse(is_writable_source(bad), bad)


class SourceRecordDbTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeProduct, NativeProject, NativeEnvironment, NativeAdvisoryIntel
            admin = User(id="admin_cvp03", name="Admin CVP03", email="admin_cvp03@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type CVP03")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="cvp03-project", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            env = NativeEnvironment(name="prod", project_id=None, product_id=prod.id)
            db.session.add(env)
            for eco, pkg in (("PyPI", "litellm"), ("PyPI", "litellm-proxy")):
                db.session.add(NativeAdvisoryIntel(
                    advisory_id="GHSA-7488-6r32-c95q", cve=CVE, ecosystem=eco, package_name=pkg,
                    first_patched_version="1.84.0", source="github_advisory",
                    summary="LiteLLM: MCP Authentication Bypass", advisory_url="https://github.com/advisories/GHSA-7488-6r32-c95q"))
            db.session.add(NativeAdvisoryIntel(advisory_id="PYSEC-2026-1", cve=None, ecosystem="PyPI",
                                               package_name="other", source="osv", summary="no cve"))
            db.session.commit()
            cls.admin_id, cls.project_id, cls.env_id = admin.id, prod.id, env.id
            db.session.remove()
            # As on a deploy: 136 meets advisory rows that already exist.
            from services.migration_service import _migrate_136_create_cve_source_record
            _migrate_136_create_cve_source_record(cls.app)

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _rows(self, cve):
        from models.native import NativeCveSourceRecord as R
        return {r.source: r for r in self.db.session.query(R).filter(R.cve == cve).all()}

    # --- migration 136 ------------------------------------------------------------

    def test_migration_136_backfilled_one_row_per_advisory_pair(self):
        rows = self._rows(CVE)
        self.assertIn('advisory:GHSA-7488-6r32-c95q', rows)
        r = rows['advisory:GHSA-7488-6r32-c95q']
        self.assertEqual(r.title, "LiteLLM: MCP Authentication Bypass")
        self.assertEqual(r.reference_links, [{'url': 'https://github.com/advisories/GHSA-7488-6r32-c95q',
                                              'type': 'ADVISORY'}])
        self.assertEqual(r.extra, {'feed': 'github_advisory'})
        from models.native import NativeCveSourceRecord as R
        self.assertEqual(self.db.session.query(R).filter(R.source == 'advisory:PYSEC-2026-1').count(), 0)

    def test_migration_136_can_run_twice_and_never_changes_an_existing_row(self):
        from sqlalchemy import text
        from services.migration_service import _migrate_136_create_cve_source_record
        self.db.session.execute(text(
            "UPDATE n_cve_source_record SET title = 'enriched by a later ingest', description = 'kept' "
            "WHERE cve = :c AND source = 'advisory:GHSA-7488-6r32-c95q'"), {'c': CVE})
        self.db.session.commit()
        before = self.db.session.execute(text("SELECT count(*) FROM n_cve_source_record")).scalar()
        _migrate_136_create_cve_source_record(self.app)
        _migrate_136_create_cve_source_record(self.app)
        self.db.session.remove()
        after = self.db.session.execute(text("SELECT count(*) FROM n_cve_source_record")).scalar()
        self.assertEqual(before, after)
        r = self._rows(CVE)['advisory:GHSA-7488-6r32-c95q']
        self.assertEqual((r.title, r.description), ('enriched by a later ingest', 'kept'))
        # restore for the other tests
        self.db.session.execute(text(
            "UPDATE n_cve_source_record SET title = 'LiteLLM: MCP Authentication Bypass', description = NULL "
            "WHERE cve = :c AND source = 'advisory:GHSA-7488-6r32-c95q'"), {'c': CVE})
        self.db.session.commit()

    # --- upsert ---------------------------------------------------------------------

    def test_a_key_the_record_lacks_keeps_the_stored_value_and_one_it_sent_empty_replaces_it(self):
        """FREV-01 D2 (it was "an empty value never erases a stored one")."""
        from services.cve_record_service import upsert_source_records
        cve = "CVE-2026-40001"
        upsert_source_records(self.db.session, [{'cve': cve, 'source': 'trivy', 'description': 'first',
                                                 'cvss': [{'version': '3.1', 'score': 5.0}], 'cwe_ids': ['CWE-79']}])
        self.db.session.commit()
        upsert_source_records(self.db.session, [{'cve': cve, 'source': 'trivy', 'description': '', 'cvss': [],
                                                 'published_at': datetime(2026, 7, 8)}])
        self.db.session.commit()
        r = self._rows(cve)['trivy']
        self.assertEqual((r.description, r.cvss, r.cwe_ids, r.published_at),
                         (None, None, ['CWE-79'], datetime(2026, 7, 8)))

    def test_a_batch_may_repeat_a_key(self):
        from services.cve_record_service import upsert_source_records
        cve = "CVE-2026-40002"
        n = upsert_source_records(self.db.session, [{'cve': cve, 'source': 'trivy', 'description': 'a'},
                                                    {'cve': cve, 'source': 'trivy', 'title': 't'},
                                                    {'cve': cve, 'source': 'dependency_check', 'description': 'b'}])
        self.db.session.commit()
        self.assertEqual(n, 2)
        rows = self._rows(cve)
        self.assertEqual((rows['trivy'].description, rows['trivy'].title), ('a', 't'))

    def test_a_non_feed_source_is_refused(self):
        from services.cve_record_service import upsert_source_records
        for source in ('legacy_finding', 'manual', ''):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    upsert_source_records(self.db.session, [{'cve': "CVE-2026-40003", 'source': source,
                                                             'description': 'user text'}])
        self.assertEqual(self._rows("CVE-2026-40003"), {})

    def test_two_concurrent_writers_of_one_key_do_not_raise(self):
        """Real concurrency: A holds the row lock uncommitted; B's upsert waits, then updates."""
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session
        from services.cve_record_service import upsert_source_records
        cve = "CVE-2026-40004"
        engine = create_engine(pg_support.schema_url())     # this worker's schema; disposed below
        errors, done = [], threading.Event()
        try:
            a = Session(engine)
            upsert_source_records(a, [{'cve': cve, 'source': 'trivy', 'description': 'from A'}])

            def writer_b():
                b = Session(engine)
                try:
                    upsert_source_records(b, [{'cve': cve, 'source': 'trivy', 'title': 'from B'}])
                    b.commit()
                except Exception as exc:        # noqa: BLE001 -- the assertion is that nothing is raised
                    errors.append(exc)
                    b.rollback()
                finally:
                    b.close()
                    done.set()

            t = threading.Thread(target=writer_b)
            t.start()
            self.assertFalse(done.wait(0.5), "B did not wait for A's uncommitted insert")
            a.commit()
            a.close()
            t.join(10)
        finally:
            engine.dispose()
        self.assertEqual(errors, [])
        r = self._rows(cve)['trivy']
        self.assertEqual((r.description, r.title), ('from A', 'from B'))

    def test_rows_are_written_in_key_order(self):
        """J1: one global lock order, whatever order the caller passes."""
        from unittest.mock import patch
        from services import cve_record_service
        seen = []
        real = self.db.session.execute

        def spy(stmt, *a, **k):
            params = stmt.compile().params
            seen.append([(params[f'cve_m{i}'], params[f'source_m{i}']) for i in range(len(stmt._multi_values[0]))])
            return real(stmt, *a, **k)

        records = [{'cve': f"CVE-2026-5{i:04d}", 'source': src, 'description': 'x'}
                   for i in (3, 1, 2) for src in ('trivy', 'dependency_check')]
        with patch.object(self.db.session, 'execute', side_effect=spy):
            cve_record_service.upsert_source_records(self.db.session, records)
        self.db.session.rollback()
        self.assertEqual(seen[0], sorted(seen[0]))

    def test_overlapping_writers_in_opposite_orders_do_not_deadlock(self):
        """J1: two threads upsert the same 1,200 keys, one ascending and one descending.

        1,200 keys is three 500-row statements per transaction, so each thread
        holds its first chunk's row locks while it asks for the other's: without
        the key order this deadlocks (checked 2026-09-28 by removing the sort).
        """
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session
        from services.cve_record_service import upsert_source_records
        keys = [{'cve': f"CVE-2026-6{i:04d}", 'source': 'trivy', 'description': 'd'} for i in range(1200)]
        engine = create_engine(pg_support.schema_url())     # this worker's schema; disposed below
        errors = []

        def writer(records):
            for _ in range(3):
                s = Session(engine)
                try:
                    upsert_source_records(s, records)
                    s.commit()
                except Exception as exc:        # noqa: BLE001 -- the assertion is that nothing is raised
                    errors.append(exc)
                    s.rollback()
                finally:
                    s.close()
        try:
            threads = [threading.Thread(target=writer, args=(keys,)),
                       threading.Thread(target=writer, args=(list(reversed(keys)),))]
            for t in threads:
                t.start()
            for t in threads:
                t.join(60)
        finally:
            engine.dispose()
        self.assertEqual(errors, [])
        self.assertEqual(len(self._rows_like("CVE-2026-6")), 1200)

    def _rows_like(self, prefix):
        from models.native import NativeCveSourceRecord as R
        return self.db.session.query(R).filter(R.cve.like(prefix + '%')).all()

    # --- the rule: user-written finding text never becomes a source record -----------

    def test_a_manual_and_edited_finding_writes_no_source_record(self):
        from models.native import NativeFinding
        cve = "CVE-2026-40005"
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True
        resp = self.client.post(f"/product/{self.project_id}/finding/new", data={
            'title': 'Manual CVP03', 'severity': 'High', 'description': 'typed by a user',
            'environment_id': str(self.env_id), 'cve': cve, 'refs': 'https://user.test/note'})
        self.assertIn(resp.status_code, (200, 302))
        finding = self.db.session.query(NativeFinding).filter_by(title='Manual CVP03').one()
        self.assertEqual(finding.cve, cve)
        resp = self.client.post(f"/finding/{finding.id}/edit", data={
            'title': 'Manual CVP03', 'severity': 'Critical', 'description': 'edited by a user'})
        self.assertIn(resp.status_code, (200, 302))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeFinding, finding.id).description, 'edited by a user')
        self.assertEqual(self._rows(cve), {})

    # --- the page reads the merged record ------------------------------------------------

    def test_a_scanner_text_without_a_provider_keeps_the_scanner_label(self):
        from services.cve_record_service import upsert_source_records
        cve = "CVE-2026-40007"
        upsert_source_records(self.db.session, [{'cve': cve, 'source': 'trivy', 'description': 'Trivy wording'}])
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True
        html = self.client.get(f"/cve/{cve}").data.decode("utf-8")
        self.assertIn("From scanner · Trivy", html)
        self.assertNotIn("NVD · via", html)

    def test_the_page_uses_the_merged_record(self):
        from services.cve_record_service import upsert_source_records
        cve = "CVE-2026-40006"
        upsert_source_records(self.db.session, [
            {'cve': cve, 'source': 'dependency_check', 'description': 'NVD wording',
             'extra': {'description_provider': 'nvd'}, 'published_at': datetime(2026, 7, 8),
             'modified_at': datetime(2026, 9, 3),
             'cvss': [{'version': '3.1', 'score': 8.2, 'severity': 'High', 'vector': 'CVSS:3.1/AV:N/AC:L',
                       'provider': 'nvd'}],
             'cwe_ids': ['CWE-287'],
             'reference_links': [{'url': 'https://example.test/patch', 'type': 'PATCH',
                                  'tags': ['PATCH', 'VENDOR_ADVISORY']}]},
            {'cve': cve, 'source': 'advisory:GHSA-aaaa-bbbb-cccc', 'title': 'Advisory title',
             'description': 'GHSA wording'},
        ])
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True
        html = self.client.get(f"/cve/{cve}").data.decode("utf-8")
        self.assertIn("Advisory title", html)
        self.assertIn("NVD wording", html)
        # A scanner that states it carries NVD's text is labelled as NVD's (CVP-00 decision 6, CVP-07 review E3).
        self.assertIn("NVD · via Dependency-Check", html)
        self.assertNotIn("From scanner · Dependency-Check", html)
        self.assertIn("From 2 sources · 2 distinct texts", html)
        self.assertIn("Jul 8, 2026", html)                  # |ldate('yMMMd'), en
        self.assertIn("CVSS 3.1 · Primary", html)
        self.assertIn("CVSS:3.1/AV:N/AC:L", html)
        self.assertIn("CWE-287", html)
        self.assertIn('href="https://example.test/patch"', html)
        self.assertIn("· Patch, Vendor Advisory", html)          # NVD reference tags (CVP-07)
        self.assertNotIn("Not seen in this install", html)


if __name__ == "__main__":
    unittest.main()
