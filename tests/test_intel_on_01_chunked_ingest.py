"""INTEL-ON-01: the EPSS and KEV ingests read and write n_vuln_intel in chunks, without ORM objects.

What must not change with that: the counts and the ingest log row, which rows are written (only those whose values
change), which findings are scored again, that a file is applied whole or not at all, and that the Projects aggregates
are dropped when a row changes. The cases the older tests of the two ingests do not reach are here.
"""
import os
import sys
import json
import unittest
from datetime import date, datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

SERVICE = 'services.vuln_intel_service'
#: An `updated_at` no ingest writes: a row that still has it was not written again.
LONG_AGO = datetime(2020, 1, 1)


def _epss(*rows):
    return ('#model_version:v2025\ncve,epss,percentile\n' + ''.join(f'{c},{s},0.5\n' for c, s in rows)).encode()


def _kev(*entries):
    return json.dumps({'vulnerabilities': [dict({'dateAdded': '2026-01-02'}, **e) for e in entries]}).encode()


class ChunkedIngestTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        # Two rows at a time, so every file here crosses a chunk boundary (the name does not exist in older code).
        chunk = mock.patch(f'{SERVICE}.INTEL_ROW_CHUNK', 2, create=True)
        chunk.start()
        self.addCleanup(chunk.stop)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------------------------------------------------

    def _rows(self):
        from models.native import NativeVulnIntel as V
        self.db.session.expire_all()
        return {r.cve: r for r in self.db.session.query(V).all()}

    def _stamp_long_ago(self):
        from models.native import NativeVulnIntel as V
        self.db.session.query(V).update({V.updated_at: LONG_AGO}, synchronize_session=False)
        self.db.session.commit()

    def _logs(self, source):
        from models.native import NativeVulnIntelIngestLog as Log
        return [r.record_count for r in self.db.session.query(Log).filter(Log.source == source).order_by(Log.id).all()]

    def _findings(self, *specs):
        """One finding per spec (a dict of `cve`, `resolved_cve`, `advisory_id`); returns their ids."""
        from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest,
                                   NativeFinding)
        session = self.db.session
        portfolio = NativeProduct(name='portfolio')
        session.add(portfolio)
        session.flush()
        project = NativeProject(name='project', prod_type_id=portfolio.id)
        session.add(project)
        session.flush()
        environment = NativeEnvironment(name='prod', product_id=project.id)
        tool = NativeScanTool(name='tool')
        session.add_all([environment, tool])
        session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today())
        session.add(test)
        session.flush()
        findings = [NativeFinding(test_id=test.id, title=f'finding {n}', severity='Low', date=date.today(), **spec)
                    for n, spec in enumerate(specs)]
        session.add_all(findings)
        session.commit()
        return [f.id for f in findings]

    def _scored(self, ingest, payload):
        """(result, ids of the findings this ingest scored again)."""
        from services import priority_service
        real, seen = priority_service.recompute_finding_priority, []

        def spy(finding, *args, **kwargs):
            seen.append(finding.id)
            return real(finding, *args, **kwargs)

        with mock.patch.object(priority_service, 'recompute_finding_priority', spy):
            result = ingest(payload, self.db.session, mode='auto')
        return result, sorted(seen)

    # -- EPSS ----------------------------------------------------------------------------------------------------------

    def test_a_cve_twice_in_a_file_counts_each_change_and_keeps_the_last_value(self):
        from services.vuln_intel_service import ingest_epss_file
        result = ingest_epss_file(_epss(('CVE-2024-1', 0.1), ('CVE-2024-2', 0.2), ('CVE-2024-3', 0.3),
                                        ('CVE-2024-1', 0.4), ('CVE-2024-2', 0.2)), self.db.session)
        self.assertEqual(result, {'processed': 5, 'updated': 4})
        self.assertEqual({c: r.epss_score for c, r in self._rows().items()},
                         {'CVE-2024-1': 0.4, 'CVE-2024-2': 0.2, 'CVE-2024-3': 0.3})
        self.assertEqual(self._logs('epss'), [5])

    def test_only_rows_whose_score_changes_are_written(self):
        from services.vuln_intel_service import ingest_epss_file
        ingest_epss_file(_epss(('CVE-2024-1', 0.1), ('CVE-2024-2', 0.2), ('CVE-2024-3', 0.3)), self.db.session)
        self._stamp_long_ago()
        result = ingest_epss_file(_epss(('CVE-2024-1', 0.1), ('CVE-2024-2', 0.25), ('CVE-2024-3', 0.3)),
                                  self.db.session)
        self.assertEqual(result, {'processed': 3, 'updated': 1})
        rows = self._rows()
        self.assertEqual([rows[c].updated_at == LONG_AGO for c in ('CVE-2024-1', 'CVE-2024-2', 'CVE-2024-3')],
                         [True, False, True])
        self.assertEqual(rows['CVE-2024-2'].epss_score, 0.25)
        self.assertEqual(self._logs('epss'), [3, 3])

    def test_a_row_the_kev_catalog_made_gets_its_score_and_keeps_its_kev_fields(self):
        from services.vuln_intel_service import ingest_epss_file, ingest_kev_file
        ingest_kev_file(_kev({'cveID': 'CVE-2024-9', 'dueDate': '2026-02-03',
                              'knownRansomwareCampaignUse': 'Known'}), self.db.session)
        self.assertIsNone(self._rows()['CVE-2024-9'].epss_score)
        result = ingest_epss_file(_epss(('CVE-2024-9', 0.7), ('CVE-2024-8', 0.1)), self.db.session)
        self.assertEqual(result, {'processed': 2, 'updated': 2})
        row = self._rows()['CVE-2024-9']
        self.assertEqual((row.epss_score, row.kev_listed, row.kev_date_added, row.kev_due_date, row.kev_ransomware_use),
                         (0.7, True, date(2026, 1, 2), date(2026, 2, 3), 'Known'))
        self.assertIs(self._rows()['CVE-2024-8'].kev_listed, False)

    def test_findings_of_a_changed_cve_are_scored_again_through_either_column(self):
        from services.vuln_intel_service import ingest_epss_file
        ingest_epss_file(_epss(('CVE-2024-1', 0.1), ('CVE-2024-2', 0.2), ('CVE-2024-3', 0.3)), self.db.session)
        direct, resolved, overridden, unchanged, other = self._findings(
            {'cve': 'CVE-2024-1'},
            {'advisory_id': 'GHSA-aaaa-bbbb-cccc', 'resolved_cve': 'CVE-2024-2'},
            # The scanner's own CVE wins over the resolved one, so a change of the latter does not concern it.
            {'cve': 'CVE-2000-1', 'resolved_cve': 'CVE-2024-2'},
            {'cve': 'CVE-2024-3'},
            {'cve': 'CVE-1999-1'})
        result, scored = self._scored(ingest_epss_file,
                                      _epss(('CVE-2024-1', 0.9), ('CVE-2024-2', 0.8), ('CVE-2024-3', 0.3),
                                            ('CVE-2024-4', 0.4)))
        self.assertEqual(result, {'processed': 4, 'updated': 3})
        self.assertEqual(scored, [direct, resolved])

    def test_a_new_cve_a_finding_carries_is_scored_and_an_unchanged_file_scores_nothing(self):
        from services.vuln_intel_service import ingest_epss_file
        mine, = self._findings({'cve': 'CVE-2024-5'})
        payload = _epss(('CVE-2024-4', 0.4), ('CVE-2024-5', 0.5), ('CVE-2024-6', 0.6))
        self.assertEqual(self._scored(ingest_epss_file, payload)[1], [mine])
        self.assertEqual(self._scored(ingest_epss_file, payload), ({'processed': 3, 'updated': 0}, []))

    def test_a_score_changed_and_changed_back_within_one_file_still_scores_the_finding(self):
        from services.vuln_intel_service import ingest_epss_file
        ingest_epss_file(_epss(('CVE-2024-1', 0.1)), self.db.session)
        self._stamp_long_ago()
        mine, = self._findings({'cve': 'CVE-2024-1'})
        result, scored = self._scored(ingest_epss_file, _epss(('CVE-2024-1', 0.9), ('CVE-2024-1', 0.1)))
        self.assertEqual(result, {'processed': 2, 'updated': 2})
        self.assertEqual(scored, [mine])
        self.assertEqual(self._rows()['CVE-2024-1'].epss_score, 0.1)

    def test_a_row_the_database_refuses_leaves_nothing_of_the_file(self):
        from services.vuln_intel_service import ingest_epss_file
        ingest_epss_file(_epss(('CVE-2024-1', 0.1)), self.db.session)
        too_long = 'CVE-' + '9' * 60
        with self.assertRaises(Exception):
            ingest_epss_file(_epss(('CVE-2024-1', 0.9), ('CVE-2024-2', 0.2), ('CVE-2024-3', 0.3), (too_long, 0.4)),
                             self.db.session)
        self.db.session.rollback()                      # what every caller does
        self.assertEqual({c: r.epss_score for c, r in self._rows().items()}, {'CVE-2024-1': 0.1})
        self.assertEqual(self._logs('epss'), [1])

    def test_an_empty_file_is_logged_with_no_rows(self):
        from services.vuln_intel_service import ingest_epss_file
        self.assertEqual(ingest_epss_file(b'#only a comment\n\n', self.db.session), {'processed': 0, 'updated': 0})
        self.assertEqual(self._logs('epss'), [0])

    def test_neither_ingest_loads_intel_rows_as_objects(self):
        from sqlalchemy import event
        from models.native import NativeVulnIntel
        from services.vuln_intel_service import ingest_epss_file, ingest_kev_file
        ingest_epss_file(_epss(('CVE-2024-1', 0.1), ('CVE-2024-2', 0.2)), self.db.session)
        self.db.session.remove()
        loaded = []

        def seen(target, context):
            loaded.append(target.cve)

        event.listen(NativeVulnIntel, 'load', seen)
        self.addCleanup(event.remove, NativeVulnIntel, 'load', seen)
        ingest_epss_file(_epss(('CVE-2024-1', 0.5), ('CVE-2024-3', 0.3)), self.db.session)
        ingest_kev_file(_kev({'cveID': 'CVE-2024-1'}), self.db.session)
        self.assertEqual(loaded, [])

    def test_the_projects_aggregates_are_dropped_only_when_a_row_changes(self):
        from services import products_cache
        from services.vuln_intel_service import ingest_epss_file, ingest_kev_file
        with mock.patch.object(products_cache, 'invalidate') as invalidate:
            ingest_epss_file(_epss(('CVE-2024-1', 0.1)), self.db.session)
            self.assertEqual(invalidate.call_count, 1)
            ingest_epss_file(_epss(('CVE-2024-1', 0.1)), self.db.session)
            self.assertEqual(invalidate.call_count, 1)
            ingest_kev_file(_kev({'cveID': 'CVE-2024-1'}), self.db.session)
            self.assertEqual(invalidate.call_count, 2)
            ingest_kev_file(_kev({'cveID': 'CVE-2024-1'}), self.db.session)
            self.assertEqual(invalidate.call_count, 2)

    # -- KEV -----------------------------------------------------------------------------------------------------------

    def test_kev_counts_listing_changing_and_delisting_and_leaves_the_rest(self):
        from services.vuln_intel_service import ingest_epss_file, ingest_kev_file
        ingest_epss_file(_epss(('CVE-2024-1', 0.1), ('CVE-2024-2', 0.2), ('CVE-2024-7', 0.7)), self.db.session)
        first = ingest_kev_file(_kev({'cveID': 'CVE-2024-1'}, {'cveID': 'CVE-2024-3'}, {'cveID': 'CVE-2024-4'}),
                                self.db.session)
        self.assertEqual(first, {'processed': 3, 'updated': 3})
        self._stamp_long_ago()
        second = ingest_kev_file(_kev({'cveID': 'CVE-2024-1'}, {'cveID': 'CVE-2024-2'},
                                      {'cveID': 'CVE-2024-4', 'dueDate': '2026-05-05'}), self.db.session)
        # CVE-2024-2 listed, CVE-2024-4 changed, CVE-2024-3 delisted; CVE-2024-1 and the unlisted row are left.
        self.assertEqual(second, {'processed': 3, 'updated': 3})
        rows = self._rows()
        self.assertEqual({c for c, r in rows.items() if r.updated_at == LONG_AGO}, {'CVE-2024-1', 'CVE-2024-7'})
        self.assertEqual({c for c, r in rows.items() if r.kev_listed}, {'CVE-2024-1', 'CVE-2024-2', 'CVE-2024-4'})
        self.assertEqual((rows['CVE-2024-3'].kev_date_added, rows['CVE-2024-3'].kev_due_date), (None, None))
        self.assertEqual(rows['CVE-2024-4'].kev_due_date, date(2026, 5, 5))
        self.assertEqual([rows[c].epss_score for c in ('CVE-2024-1', 'CVE-2024-2', 'CVE-2024-7')], [0.1, 0.2, 0.7])
        self.assertEqual(self._logs('kev'), [3, 3])

    def test_a_cve_twice_in_the_catalog_counts_each_change_and_keeps_the_last(self):
        from services.vuln_intel_service import ingest_kev_file
        result = ingest_kev_file(_kev({'cveID': 'CVE-2024-1'}, {'cveID': 'CVE-2024-1'},
                                      {'cveID': 'CVE-2024-1', 'dueDate': '2026-05-05'}), self.db.session)
        self.assertEqual(result, {'processed': 3, 'updated': 2})
        self.assertEqual(self._rows()['CVE-2024-1'].kev_due_date, date(2026, 5, 5))

    def test_kev_scores_again_only_the_findings_of_changed_cves(self):
        from services.vuln_intel_service import ingest_kev_file
        ingest_kev_file(_kev({'cveID': 'CVE-2024-1'}, {'cveID': 'CVE-2024-2'}), self.db.session)
        kept, delisted, listed = self._findings({'cve': 'CVE-2024-1'}, {'cve': 'CVE-2024-2'}, {'cve': 'CVE-2024-3'})
        result, scored = self._scored(ingest_kev_file, _kev({'cveID': 'CVE-2024-1'}, {'cveID': 'CVE-2024-3'}))
        self.assertEqual(result, {'processed': 2, 'updated': 2})
        self.assertEqual(scored, [delisted, listed])
