"""CVP-11 C and D — NVD's CVE content (`services/nvd_content_service.py`) and the CVE page's Fetch from NVD button.

Plan: internal plan CVP-11. No network: the sync and the button are tested against
a fake client that answers like NVD's API 2.0 (records shaped after what the API returned on 2026-10-22 for
CVE-2026-91403 and CVE-2021-44228, plan §7). Pinned here:

- reducing a record: English description, CVSS v4.0/v3.1/v3.0/v2 with vector, score, severity, provider and NVD's
  Primary/Secondary, CWE ids (NVD-CWE-* dropped), http(s) references, dates, status; control characters dropped;
- the writer: the `nvd` row replaced whole, never by an older record; the coalescing writer refuses the source;
- the merge: a scanner record carrying NVD text still wins, NVD's own row beats an advisory, dates scanner > NVD >
  advisory, a CNA score NVD calls Primary is primary while NVD has none of its own;
- the sync (scope: published in the last 12 months, KEV, finding-linked, already held; organizer decision
  2026-10-22): the first fill by `published` windows from 12 months back, at most 119 days each; then the change
  windows from the cursor, which store only the records in scope and count the rest; the page and time budgets and
  the resume at the stored index (both kinds); the back-off when NVD's total shrinks; the by-id fill of KEV and
  finding-linked CVEs and its `missing` note; failures (a failed read is never "no data"; a broken transfer is asked
  again twice; a 403 never); retention by `published`; the switch off; stepping aside under the feed; the claim and
  `job_run`;
- the button: admin and sec_admin only, CSRF, switch off, the feed, cooldown, audit rows, no exception text, the page
  showing the stored content afterwards.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import nvd_content_service as content  # noqa: E402
from services import nvd_cve_service as nvd  # noqa: E402
from tests import pg_support  # noqa: E402

NOW = datetime(2026, 10, 22, 5, 15)
CVE = 'CVE-2026-91403'
V31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'
ORACLE_TEXT = ('Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product '
               'of Oracle Java SE (component: JSSE).')


def _iso(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%S.000')


def _cve(cve_id=CVE, *, modified=None, published=None, status='Received', description=ORACLE_TEXT, metrics=None,
         weaknesses=None, references=None):
    """An NVD API 2.0 `cve` object in the shape the API returned for CVE-2026-91403 on 2026-10-22."""
    record = {'id': cve_id, 'sourceIdentifier': 'secalert_us@oracle.com',
              'published': published or '2026-10-21T22:16:50.243',
              'lastModified': modified or '2026-10-21T22:16:50.243', 'vulnStatus': status, 'cveTags': [],
              'descriptions': [{'lang': 'en', 'value': description}],
              'metrics': metrics if metrics is not None else {'cvssMetricV31': [{
                  'source': 'secalert_us@oracle.com', 'type': 'Primary',
                  'cvssData': {'version': '3.1', 'vectorString': V31, 'baseScore': 9.1, 'baseSeverity': 'CRITICAL'},
                  'exploitabilityScore': 3.9, 'impactScore': 5.2}]},
              'references': references if references is not None else [
                  {'url': 'https://www.oracle.com/security-alerts/alert-cve-2026-91403.html',
                   'source': 'secalert_us@oracle.com'}]}
    if weaknesses is not None:
        record['weaknesses'] = weaknesses
    return record


def _page(records, *, start=0, total=None):
    return {'resultsPerPage': len(records), 'startIndex': start,
            'totalResults': len(records) if total is None else total, 'format': 'NVD_CVE', 'version': '2.0',
            'timestamp': '2026-10-22T05:15:00.000', 'vulnerabilities': [{'cve': r} for r in records]}


class FakeClient:
    """Answers like NVD: `records` by id; `window` (records with their dates) by lastModified window or by published
    window, two per page. `fail` maps a call number (0-based) to the NvdApiError that call raises. `max_requests` as
    NvdClient's."""

    def __init__(self, records=(), window=(), *, max_requests=40, fail=None, per_page=2):
        self.records = {r['id']: r for r in records}
        self.window = list(window)
        self.max_requests, self.fail, self.per_page = max_requests, dict(fail or {}), per_page
        self.calls = []

    def _call(self, entry):
        if len(self.calls) >= self.max_requests:
            raise nvd.RequestBudgetSpent()
        number = len(self.calls)
        self.calls.append(entry)
        if number in self.fail:
            raise self.fail[number]

    def by_ids(self, ids):
        self._call(('ids', list(ids)))
        return _page([self.records[i] for i in ids if i in self.records])

    def in_window(self, start, end, field='lastModified'):
        return [r for r in self.window if start <= nvd._parse_time(r[field]) <= end]

    def modified_between(self, start, end, start_index=0):
        self._call(('window', start, end, start_index))
        found = self.in_window(start, end)
        return _page(found[start_index:start_index + self.per_page], start=start_index, total=len(found))

    def published_between(self, start, end, start_index=0):
        self._call(('published', start, end, start_index))
        found = self.in_window(start, end, 'published')
        return _page(found[start_index:start_index + self.per_page], start=start_index, total=len(found))

    def window_calls(self):
        """The change-window calls (`lastModified`)."""
        return [c for c in self.calls if c[0] == 'window']

    def published_calls(self):
        return [c for c in self.calls if c[0] == 'published']

    def id_calls(self):
        return [c[1] for c in self.calls if c[0] == 'ids']


# -- reducing a record (no database) ---------------------------------------------------------------------------------

class ContentRecordTestCase(unittest.TestCase):

    def test_the_fields_kept_from_a_received_cve(self):
        row = content.content_record(_cve())
        self.assertEqual((row['cve'], row['source']), (CVE, 'nvd'))
        self.assertEqual(row['description'], ORACLE_TEXT)
        self.assertEqual(row['published_at'], datetime(2026, 10, 21, 22, 16, 50, 243000))
        self.assertEqual(row['modified_at'], datetime(2026, 10, 21, 22, 16, 50, 243000))
        self.assertEqual(row['cvss'], [{'version': '3.1', 'score': 9.1, 'vector': V31,
                                        'provider': 'secalert_us@oracle.com', 'severity': 'Critical',
                                        'nvd_type': 'Primary'}])
        self.assertIsNone(row['cwe_ids'])
        self.assertEqual(row['reference_links'], [{'url': 'https://www.oracle.com/security-alerts/'
                                                          'alert-cve-2026-91403.html', 'type': '', 'tags': []}])
        self.assertEqual(row['extra'], {'vuln_status': 'Received', 'source_identifier': 'secalert_us@oracle.com',
                                        'description_provider': 'nvd'})

    def test_every_cvss_version_and_the_metrics_that_are_not_cvss(self):
        metrics = {
            'cvssMetricV40': [{'source': 'nvd@nist.gov', 'type': 'Primary', 'cvssData': {
                'version': '4.0', 'vectorString': 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
                'baseScore': 9.3, 'baseSeverity': 'CRITICAL'}}],
            'cvssMetricV31': [{'source': 'nvd@nist.gov', 'type': 'Primary', 'cvssData': {
                'version': '3.1', 'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'baseScore': 10.0,
                'baseSeverity': 'CRITICAL'}},
                {'source': '134c704f-9b21-4f2e-91b3-4a467353bcc0', 'type': 'Secondary', 'cvssData': {
                    'version': '3.1', 'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                    'baseScore': 10.0, 'baseSeverity': 'CRITICAL'}}],
            # V2's severity sits beside cvssData (CVE-2021-44228, 2026-10-22).
            'cvssMetricV2': [{'source': 'nvd@nist.gov', 'type': 'Primary', 'baseSeverity': 'HIGH', 'cvssData': {
                'version': '2.0', 'vectorString': 'AV:N/AC:M/Au:N/C:C/I:C/A:C', 'baseScore': 9.3}}],
            # SSVC (CISA's ADP) has no cvssData: skipped, never an error.
            'ssvcV203': [{'source': '134c704f-9b21-4f2e-91b3-4a467353bcc0', 'ssvcData': {'role': 'CISA Coordinator'}}],
        }
        cvss = content.content_record(_cve(metrics=metrics))['cvss']
        self.assertEqual([(c['version'], c['score'], c['provider'], c.get('nvd_type')) for c in cvss],
                         [('4.0', 9.3, 'nvd', 'Primary'), ('3.1', 10.0, 'nvd', 'Primary'),
                          ('3.1', 10.0, '134c704f-9b21-4f2e-91b3-4a467353bcc0', 'Secondary'),
                          ('2.0', 9.3, 'nvd', 'Primary')])
        self.assertEqual(cvss[3]['severity'], 'High')

    def test_weaknesses_references_and_bounds(self):
        refs = [{'url': 'https://example.test/a', 'tags': ['Patch', 'Vendor Advisory']},
                {'url': 'https://example.test/a', 'tags': ['Exploit']},             # the same URL once
                {'url': 'javascript:alert(1)'},                                      # never a link
                {'url': 'ftp://example.test/x'}]
        refs += [{'url': f'https://example.test/r{i}'} for i in range(content.MAX_REFERENCES + 5)]
        row = content.content_record(_cve(
            description='Line one.\x00\x07 Line two.\nThird.',
            weaknesses=[{'source': 'security@apache.org', 'type': 'Secondary',
                         'description': [{'lang': 'en', 'value': 'CWE-20'}, {'lang': 'en', 'value': 'CWE-502'}]},
                        {'source': 'nvd@nist.gov', 'type': 'Primary',
                         'description': [{'lang': 'en', 'value': 'NVD-CWE-noinfo'},
                                         {'lang': 'en', 'value': 'CWE-20'}]}],
            references=refs))
        self.assertEqual(row['description'], 'Line one. Line two.\nThird.')
        self.assertEqual(row['cwe_ids'], ['CWE-20', 'CWE-502'])
        self.assertEqual(len(row['reference_links']), content.MAX_REFERENCES)
        self.assertEqual(row['reference_links'][0], {'url': 'https://example.test/a', 'type': '',
                                                     'tags': ['Patch', 'Vendor Advisory']})
        self.assertNotIn('javascript:alert(1)', [r['url'] for r in row['reference_links']])
        self.assertEqual(row['extra']['references_total'], content.MAX_REFERENCES + 6)

    def test_what_is_not_a_record(self):
        for value in (None, [], {'id': 'not-a-cve'}, {'id': 'CVE-26-1'}):
            with self.subTest(value=value):
                self.assertIsNone(content.content_record(value))
        row = content.content_record({'id': 'cve-2026-00001'})
        self.assertEqual(row['cve'], 'CVE-2026-00001')
        self.assertIsNone(row['description'])
        self.assertIsNone(row['extra'])


class MergeTestCase(unittest.TestCase):
    """`cve_record_service.merge` with the `nvd` source (pure, no database)."""

    def _nvd(self, **kw):
        row = content.content_record(_cve(**kw))
        row['updated_at'] = datetime(2026, 10, 22, 6, 0)
        return row

    def test_nvd_text_beats_an_advisory_and_its_dates_and_primary_score_show(self):
        from services.cve_record_service import merge
        ghsa = {'cve': CVE, 'source': 'advisory:GHSA-aaaa-bbbb-cccc', 'description': 'GHSA text',
                'published_at': datetime(2026, 9, 1), 'updated_at': datetime(2026, 10, 22, 7, 0)}
        record = merge(CVE, [ghsa, self._nvd()])
        self.assertEqual((record.description.source, record.description.value), ('nvd', ORACLE_TEXT))
        self.assertEqual(record.published_at.source, 'nvd')
        primary = record.cvss[0]
        self.assertTrue(primary.primary, "NVD's record calls the CNA's score Primary while NVD has none")
        self.assertEqual((primary.score, primary.sources), (9.1, ['nvd']))
        self.assertIn('nvd', record.source_times)

    def test_a_newer_scanner_record_wins_for_its_fields(self):
        from services.cve_record_service import merge
        trivy = {'cve': CVE, 'source': 'trivy', 'description': 'NVD text as Trivy reports it',
                 'extra': {'description_provider': 'nvd'}, 'published_at': datetime(2026, 10, 20),
                 # FREV-01 D1: the scanner copy wins only when it is newer than NVD's own row (lastModified 10-21).
                 'modified_at': datetime(2026, 10, 22), 'updated_at': datetime(2026, 10, 1)}
        record = merge(CVE, [self._nvd(), trivy])
        self.assertEqual(record.description.source, 'trivy')
        self.assertEqual(record.published_at.source, 'trivy')
        self.assertEqual([t.source for t in record.texts], ['trivy', 'nvd'])

    def test_nvds_own_score_outranks_a_cna_primary(self):
        from services.cve_record_service import merge
        metrics = {'cvssMetricV31': [
            {'source': 'secalert_us@oracle.com', 'type': 'Secondary', 'cvssData': {
                'version': '3.1', 'vectorString': V31, 'baseScore': 9.1}},
            {'source': 'nvd@nist.gov', 'type': 'Primary', 'cvssData': {
                'version': '3.1', 'vectorString': 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 'baseScore': 7.4}}]}
        record = merge(CVE, [self._nvd(metrics=metrics, status='Analyzed')])
        self.assertEqual([(e.provider, e.primary) for e in record.cvss],
                         [('nvd', True), ('secalert_us@oracle.com', False)])

    def test_the_source_label(self):
        from services.cve_record_service import is_feed_source, is_writable_source, source_label
        self.assertEqual(source_label('nvd'), 'NVD')
        self.assertTrue(is_feed_source('nvd'))
        self.assertTrue(is_writable_source('nvd'))


# -- the database ----------------------------------------------------------------------------------------------------

class _DbCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import AuditLog, db
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        from models.native import NativeCveSourceRecord, NativeNvdContentState, NativeVulnIntel
        self.db = db
        self.addCleanup(db.session.remove)
        db.session.query(NativeCveSourceRecord).delete()
        db.session.query(NativeNvdContentState).delete()
        db.session.query(NativeVulnIntel).delete()
        db.session.query(ScheduledJobClaim).filter(ScheduledJobClaim.job_name.like('nvd_cve_%')).delete(
            synchronize_session=False)
        db.session.query(ScheduledJobRun).filter_by(job_name=content.JOB_NAME).delete()
        db.session.query(AuditLog).filter(AuditLog.action.like('nvd_cve_fetch%')).delete(synchronize_session=False)
        db.session.commit()

    def _stored(self, cve=CVE):
        from models.native import NativeCveSourceRecord as Record
        self.db.session.expire_all()
        return self.db.session.query(Record).filter_by(cve=cve, source='nvd').one_or_none()

    def _state(self):
        from models.native import NativeNvdContentState
        self.db.session.expire_all()
        return self.db.session.get(NativeNvdContentState, 1)

    def _set_state(self, **values):
        content._state(self.db.session)
        state = self._state()
        for key, value in values.items():
            setattr(state, key, value)
        self.db.session.commit()

    def _delta(self, cursor_at, **values):
        """A state whose first fill is done, so the change walk reads from `cursor_at`."""
        self._set_state(backfill_from=cursor_at - timedelta(days=content.SCOPE_DAYS), backfill_until=cursor_at,
                        backfill_cursor=cursor_at, cursor_at=cursor_at, **values)

    def _sync(self, client, *, now=NOW, scope=(), **kw):
        return content.sync(self.db.session, client, now=now, scope=scope, **kw)


class WriterTestCase(_DbCase):

    def test_the_row_is_replaced_whole_and_never_by_an_older_record(self):
        from services.cve_record_service import upsert_nvd_records
        newer = content.content_record(_cve(modified='2026-10-22T08:00:00.000', references=[
            {'url': 'https://example.test/new'}]))
        older = content.content_record(_cve(modified='2026-10-21T08:00:00.000', description='Older text.'))
        self.assertEqual(upsert_nvd_records(self.db.session, [newer]), 1)
        self.db.session.commit()
        self.assertEqual(upsert_nvd_records(self.db.session, [older]), 0, 'an older record replaces nothing')
        self.db.session.commit()
        self.assertEqual(self._stored().description, ORACLE_TEXT)
        latest = content.content_record(_cve(modified='2026-10-23T08:00:00.000', references=[], metrics={}))
        self.assertEqual(upsert_nvd_records(self.db.session, [latest]), 1)
        self.db.session.commit()
        stored = self._stored()
        self.assertIsNone(stored.reference_links, 'a reference NVD dropped is gone: the row is replaced whole')
        self.assertIsNone(stored.cvss)

    def test_the_merging_writer_refuses_the_nvd_source(self):
        from services.cve_record_service import upsert_source_records, upsert_nvd_records
        with self.assertRaises(ValueError):
            upsert_source_records(self.db.session, [{'cve': CVE, 'source': 'nvd', 'description': 'x'}])
        with self.assertRaises(ValueError):
            upsert_nvd_records(self.db.session, [{'cve': CVE, 'source': 'kev', 'description': 'x'}])
        self.db.session.rollback()


class WindowTestCase(_DbCase):

    def test_the_first_fill_reads_twelve_months_of_published_windows_of_at_most_119_days(self):
        window = [_cve(f'CVE-2026-1000{i}', published=_iso(NOW - timedelta(days=days)),
                       modified=_iso(NOW - timedelta(days=days)))
                  for i, days in enumerate((300, 200, 100, 1))]
        window.append(_cve('CVE-2024-10009', published=_iso(NOW - timedelta(days=500)),
                           modified=_iso(NOW - timedelta(days=2))))      # modified this year, published earlier
        client = FakeClient(window=window)
        stats = self._sync(client)
        calls = client.published_calls()
        self.assertEqual(calls[0][1], NOW - timedelta(days=content.SCOPE_DAYS))
        for _kind, start, end, _index in calls:
            self.assertLessEqual(end - start, timedelta(days=nvd.WINDOW_MAX_DAYS))
        self.assertEqual(calls[-1][2], NOW)
        self.assertEqual(client.window_calls(), [], 'the change walk starts at the fill\'s own time: nothing to read')
        for record in window[:4]:
            self.assertIsNotNone(self._stored(record['id']), record['id'])
        self.assertIsNone(self._stored('CVE-2024-10009'), 'modified within 12 months alone is not in scope')
        state = self._state()
        self.assertEqual((state.backfill_from, state.backfill_until, state.backfill_cursor),
                         (NOW - timedelta(days=content.SCOPE_DAYS), NOW, NOW))
        self.assertEqual((state.cursor_at, state.caught_up_at, state.window_start, state.window_kind),
                         (NOW, NOW, None, None))
        self.assertEqual((stats['written'], stats['windows_completed'], stats['caught_up'], stats['backfill_done']),
                         (4, 4, True, True))

    def test_a_fill_window_left_unfinished_resumes_at_its_index_and_the_changes_follow(self):
        window = [_cve(f'CVE-2026-1100{i}', published=_iso(NOW - timedelta(days=5, minutes=i)),
                       modified=_iso(NOW - timedelta(days=5, minutes=i))) for i in range(3)]
        first = FakeClient(window=window, max_requests=4)    # three empty published windows, then one page of two
        stats = self._sync(first)
        self.assertTrue(stats['budget_spent'])
        self.assertFalse(stats['backfill_done'])
        state = self._state()
        self.assertEqual((state.window_kind, state.window_index, state.window_total), ('published', 2, 3))
        self.assertIsNone(self._stored('CVE-2026-11002'))
        later = NOW + timedelta(days=1)
        changed = _cve('CVE-2026-11000', published=_iso(NOW - timedelta(days=5)),
                       modified=_iso(later - timedelta(hours=2)), description='Updated by NVD.')
        second = FakeClient(window=[changed] + window[1:])      # same published order as the first night
        stats = self._sync(second, now=later)
        self.assertEqual(second.published_calls()[0][3], 2, 'the published window resumes at its index')
        self.assertEqual(second.published_calls()[0][2], NOW, 'the fill ends at the first run\'s time')
        self.assertIsNotNone(self._stored('CVE-2026-11002'))
        self.assertEqual(second.window_calls()[0][1], NOW - nvd.WINDOW_OVERLAP,
                         'the changes are read from the fill\'s start, so none made during it is missed')
        self.assertEqual(self._stored('CVE-2026-11000').description, 'Updated by NVD.')
        self.assertTrue(stats['backfill_done'])
        self.assertEqual(self._state().cursor_at, later)

    def test_the_next_night_reads_only_the_delta_from_the_cursor(self):
        self._delta(NOW - timedelta(days=1))
        client = FakeClient(window=[_cve(modified=_iso(NOW - timedelta(hours=3)))])
        self._sync(client)
        self.assertEqual(client.window_calls(), [('window', NOW - timedelta(days=1) - nvd.WINDOW_OVERLAP, NOW, 0)])
        self.assertEqual(client.published_calls(), [])
        self.assertEqual(self._state().cursor_at, NOW)
        self.assertIsNotNone(self._stored())

    def test_a_change_is_stored_only_for_a_cve_in_scope(self):
        from services.cve_record_service import upsert_nvd_records
        old = _iso(NOW - timedelta(days=900))
        changed = _iso(NOW - timedelta(hours=5))
        held = _cve('CVE-2023-12001', published=old, modified=_iso(NOW - timedelta(days=30)), description='Held.')
        upsert_nvd_records(self.db.session, [content.content_record(held)])
        self.db.session.commit()
        self._delta(NOW - timedelta(days=1))
        window = [_cve('CVE-2026-12000', published=_iso(NOW - timedelta(days=40)), modified=changed),   # recent
                  _cve('CVE-2023-12001', published=old, modified=changed, description='Held, updated.'),  # held
                  _cve('CVE-2023-12002', published=old, modified=changed),                                 # KEV/linked
                  _cve('CVE-2023-12003', published=old, modified=changed)]                                 # out
        stats = self._sync(FakeClient(window=window), scope=['CVE-2023-12002'])
        self.assertIsNotNone(self._stored('CVE-2026-12000'))
        self.assertEqual(self._stored('CVE-2023-12001').description, 'Held, updated.')
        self.assertIsNotNone(self._stored('CVE-2023-12002'))
        self.assertIsNone(self._stored('CVE-2023-12003'))
        self.assertEqual(stats['out_of_scope'], 1)

    def test_a_cursor_minutes_old_reads_nothing(self):
        self._delta(NOW - timedelta(minutes=2))
        client = FakeClient()
        stats = self._sync(client)
        self.assertEqual(client.calls, [])
        self.assertTrue(stats['caught_up'])

    def test_the_page_budget_stops_mid_window_and_the_next_run_resumes_at_the_index(self):
        start = NOW - timedelta(days=20)
        self._delta(start)
        window = [_cve(f'CVE-2026-2000{i}', modified=_iso(NOW - timedelta(days=10, minutes=i))) for i in range(5)]
        first = FakeClient(window=window, max_requests=2)
        stats = self._sync(first)
        self.assertTrue(stats['budget_spent'])
        state = self._state()
        self.assertEqual((state.window_kind, state.window_index, state.window_total), ('modified', 4, 5))
        self.assertEqual(state.cursor_at, start, 'the cursor moves only when a window is complete')
        self.assertIsNone(self._stored('CVE-2026-20004'))
        later = NOW + timedelta(days=1)
        second = FakeClient(window=window)
        self._sync(second, now=later)
        self.assertEqual(second.window_calls()[0], ('window', start - nvd.WINDOW_OVERLAP, NOW, 4))
        self.assertIsNotNone(self._stored('CVE-2026-20004'))
        self.assertEqual(self._state().cursor_at, later)

    def test_the_time_budget_stops_before_the_next_request(self):
        self._delta(NOW - timedelta(days=2))
        client = FakeClient(window=[_cve(modified=_iso(NOW - timedelta(days=1)))])
        stats = self._sync(client, deadline=10.0, clock=lambda: 11.0)
        self.assertEqual(client.calls, [])
        self.assertTrue(stats['budget_spent'])

    def test_a_shrinking_total_steps_back_so_nothing_is_skipped(self):
        start = NOW - timedelta(days=20)
        window = [_cve(f'CVE-2026-3000{i}', modified=_iso(NOW - timedelta(days=10, minutes=i))) for i in range(5)]
        self._delta(start, window_kind='modified', window_start=start - nvd.WINDOW_OVERLAP, window_end=NOW,
                    window_index=4, window_total=6)
        client = FakeClient(window=window)
        stats = self._sync(client)
        self.assertEqual([c[3] for c in client.window_calls()][:2], [4, 3])
        self.assertEqual(stats['backoffs'], 1)
        self.assertIsNotNone(self._stored('CVE-2026-30003'))
        self.assertIsNotNone(self._stored('CVE-2026-30004'))


class ScopeTestCase(_DbCase):

    def _finding(self, cve, *, open_=False):
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
        n = self.db.session.query(NativeProject).count()
        project = NativeProject(name=f'cvp11-{self._testMethodName[:60]}-{n}')
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        tool = NativeScanTool(name=f'cvp11-tool-{project.id}')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(title='T', environment_id=env.id, scan_tool_id=tool.id)
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeFinding(title=f'x - {cve}', severity='High', active=open_, false_p=False,
                                          duplicate=False, out_of_scope=False, risk_accepted=False, cve=cve,
                                          component_name="cvp11-component",
                                          test_id=test.id))
        self.db.session.commit()

    def test_kev_listed_and_finding_linked_cves_are_the_scope(self):
        from models.native import NativeVulnIntel
        self.db.session.add_all([NativeVulnIntel(cve='CVE-2021-44228', kev_listed=True),
                                 NativeVulnIntel(cve='CVE-2024-00001', kev_listed=False, epss_score=0.1)])
        self.db.session.commit()
        self._finding('cve-2025-11111')                         # closed and lower case: still linked
        self._finding('not a cve')
        self.assertEqual(content.scope_cves(self.db.session), ['CVE-2021-44228', 'CVE-2025-11111'])

    def test_cves_not_held_are_fetched_by_id_and_a_missing_one_waits_a_week(self):
        from services.cve_record_service import upsert_nvd_records
        upsert_nvd_records(self.db.session, [content.content_record(_cve('CVE-2026-40001'))])
        self.db.session.commit()
        self._delta(NOW - timedelta(minutes=1))
        scope = ['CVE-2026-40001', 'CVE-2026-40002', 'CVE-2026-40003']
        client = FakeClient(records=[_cve('CVE-2026-40002')])
        stats = self._sync(client, scope=scope)
        self.assertEqual(client.id_calls(), [['CVE-2026-40002', 'CVE-2026-40003']], 'a held CVE is not asked again')
        self.assertIsNotNone(self._stored('CVE-2026-40002'))
        self.assertIsNone(self._stored('CVE-2026-40003'), 'not returned is never written as "nothing"')
        self.assertEqual(self._state().missing, {'CVE-2026-40003': NOW.date().isoformat()})
        self.assertEqual(stats['missing'], 1)

        tomorrow = FakeClient(records=[_cve('CVE-2026-40003')])
        self._delta(NOW + timedelta(days=1) - timedelta(minutes=1))
        self._sync(tomorrow, now=NOW + timedelta(days=1), scope=scope)
        self.assertEqual(tomorrow.id_calls(), [], 'asked again only after a week')

        later = NOW + timedelta(days=content.MISSING_RETRY_DAYS + 1)
        self._delta(later - timedelta(minutes=1))
        week = FakeClient(records=[_cve('CVE-2026-40003')])
        self._sync(week, now=later, scope=scope)
        self.assertEqual(week.id_calls(), [['CVE-2026-40003']])
        self.assertIsNotNone(self._stored('CVE-2026-40003'))
        self.assertFalse(self._state().missing)

    def test_an_id_nvd_refuses_is_isolated_and_noted(self):
        self._delta(NOW - timedelta(minutes=1))

        class Refusing(FakeClient):
            def by_ids(self, ids):
                if 'CVE-2026-40012' in ids:
                    self._call(('ids', list(ids)))
                    raise nvd.NvdApiError('http_404', 404, 'Invalid cveIds parameter')
                return super().by_ids(ids)

        client = Refusing(records=[_cve('CVE-2026-40011')])
        stats = self._sync(client, scope=['CVE-2026-40011', 'CVE-2026-40012'])
        self.assertEqual(stats['refused'], 1)
        self.assertIsNotNone(self._stored('CVE-2026-40011'))
        self.assertIn('CVE-2026-40012', self._state().missing)

    def test_the_by_id_fill_takes_at_most_its_share_of_the_requests(self):
        self._delta(NOW - timedelta(days=1))
        scope = [f'CVE-2026-{50000 + i}' for i in range(450)]
        client = FakeClient(max_requests=4)
        stats = self._sync(client, scope=scope)
        self.assertEqual(len(client.id_calls()), 2)
        self.assertTrue(stats['ids_left'])
        self.assertEqual(len(client.window_calls()), 1, 'the windows get the rest')


class FailureTestCase(_DbCase):

    def test_a_failed_by_id_read_notes_nothing_missing(self):
        self._delta(NOW - timedelta(minutes=1))
        client = FakeClient(records=[_cve()], fail={0: nvd.NvdApiError('http_503', 503)})
        stats = self._sync(client, scope=[CVE])
        self.assertEqual((stats['failed_requests'], stats['error']), (1, 'http_503'))
        self.assertIsNone(self._stored())
        self.assertFalse(self._state().missing, 'a failed read is not "NVD has nothing"')

    def test_a_broken_transfer_is_asked_again_twice_then_the_run_stops(self):
        self._delta(NOW - timedelta(days=2))
        broken = nvd.NvdApiError('network_error', None, 'ChunkedEncodingError')
        client = FakeClient(window=[_cve(modified=_iso(NOW - timedelta(days=1)))],
                            fail={0: broken, 1: broken, 2: broken})
        stats = self._sync(client)
        self.assertEqual((stats['retries'], stats['failed_requests'], stats['error']), (2, 3, 'network_error'))
        self.assertIsNone(self._stored())
        self.assertEqual(self._state().cursor_at, NOW - timedelta(days=2))

    def test_one_broken_transfer_then_the_page_arrives(self):
        self._delta(NOW - timedelta(days=2))
        client = FakeClient(window=[_cve(modified=_iso(NOW - timedelta(days=1)))],
                            fail={0: nvd.NvdApiError('network_error', None, 'ReadTimeout')})
        stats = self._sync(client)
        self.assertEqual((stats['retries'], stats['error']), (1, None))
        self.assertIsNotNone(self._stored())

    def test_a_rate_limit_is_never_retried_and_earlier_pages_stay(self):
        start = NOW - timedelta(days=20)
        self._delta(start)
        window = [_cve(f'CVE-2026-6000{i}', modified=_iso(NOW - timedelta(days=10, minutes=i))) for i in range(5)]
        client = FakeClient(window=window, fail={2: nvd.NvdApiError('http_403', 403)})
        stats = self._sync(client)
        self.assertEqual((stats['retries'], stats['error']), (0, 'http_403'))
        self.assertIsNotNone(self._stored('CVE-2026-60003'))
        self.assertIsNone(self._stored('CVE-2026-60004'))
        self.assertEqual(self._state().window_index, 4)

    def test_a_page_that_does_not_continue_where_the_last_ended_fails_the_read(self):
        self._delta(NOW - timedelta(days=2))

        class Gapped(FakeClient):
            def modified_between(self, start, end, start_index=0):
                page = super().modified_between(start, end, start_index)
                page['startIndex'] = start_index + 1
                return page

        stats = self._sync(Gapped(window=[_cve(modified=_iso(NOW - timedelta(days=1)))]))
        self.assertEqual(stats['error'], 'page_gap')
        self.assertIsNone(self._stored())

    def test_every_request_failing_fails_the_step_in_job_health(self):
        from models.dashboard import ScheduledJobRun
        self._delta(NOW - timedelta(days=2))
        client = FakeClient(fail={0: nvd.NvdApiError('http_403', 403)})
        with mock.patch.object(content, 'content_sync_enabled', return_value=True), \
                self.assertRaises(content.NvdContentSyncFailed):
            content.run_nvd_content_sync(self.app, client=client)
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name=content.JOB_NAME).one()
        self.assertEqual(run.status, 'failed')


class RetentionTestCase(_DbCase):

    def _row(self, cve, *, modified, published=None, seen=None):
        from models.native import NativeCveSourceRecord as Record
        from services.cve_record_service import upsert_nvd_records
        upsert_nvd_records(self.db.session, [content.content_record(_cve(
            cve, modified=_iso(modified), published=_iso(published or modified)))])
        self.db.session.query(Record).filter_by(cve=cve, source='nvd').update(
            {'seen_at': seen or NOW - timedelta(days=60)})
        self.db.session.commit()

    def test_only_rows_out_of_scope_for_good_are_pruned(self):
        from models.native import NativeVulnIntel
        old = NOW - timedelta(days=400)
        self._row('CVE-2024-70001', modified=old)                                  # pruned
        self._row('CVE-2024-70002', modified=old)                                  # KEV: kept
        self._row('CVE-2024-70003', modified=NOW - timedelta(days=30))             # published this year: kept
        self._row('CVE-2024-70004', modified=old, seen=NOW - timedelta(days=3))   # written lately (a fetch): kept
        # Modified this year but published earlier: the scope compares `published` (organizer decision 2026-10-22).
        self._row('CVE-2024-70005', modified=NOW - timedelta(days=30), published=old)
        self.db.session.add(NativeVulnIntel(cve='CVE-2024-70002', kev_listed=True))
        self.db.session.commit()
        self.assertEqual(content.prune(self.db.session, NOW), 2)
        self.db.session.commit()
        self.assertIsNone(self._stored('CVE-2024-70001'))
        self.assertIsNone(self._stored('CVE-2024-70005'))
        for kept in ('CVE-2024-70002', 'CVE-2024-70003', 'CVE-2024-70004'):
            self.assertIsNotNone(self._stored(kept), kept)

    def test_the_pass_runs_weekly_and_only_once_caught_up(self):
        old = NOW - timedelta(days=400)
        self._row('CVE-2024-70011', modified=old)
        self._delta(NOW - timedelta(days=200))                    # still walking: no pass
        self._sync(FakeClient(max_requests=1))
        self.assertIsNotNone(self._stored('CVE-2024-70011'))
        self._delta(NOW - timedelta(minutes=1), window_kind=None, window_start=None, window_end=None,
                    caught_up_at=NOW - timedelta(days=1))
        stats = self._sync(FakeClient())
        self.assertEqual(stats['pruned'], 1)
        self._row('CVE-2024-70012', modified=old)
        stats = self._sync(FakeClient(), now=NOW + timedelta(days=1))
        self.assertEqual(stats['pruned'], 0, 'once a week')
        self.assertIsNotNone(self._stored('CVE-2024-70012'))


class StepTestCase(_DbCase):

    def test_off_by_default_it_does_nothing(self):
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        from services.intel_chain_service import step_is_switched_off
        client = FakeClient(window=[_cve()])
        self.assertIsNone(content.run_nvd_content_sync(self.app, client=client))
        self.assertEqual(client.calls, [])
        self.assertIsNone(self.db.session.query(ScheduledJobClaim).filter_by(job_name=content.JOB_NAME).first())
        self.assertIsNone(self.db.session.query(ScheduledJobRun).filter_by(job_name=content.JOB_NAME).first())
        self.assertTrue(step_is_switched_off(content.JOB_NAME, self.app.config.get('SETTINGS_SERVICE'),
                                             self.db.session))
        from services.setting_registry import default_of
        self.assertIs(default_of(content.SWITCH), False)

    def test_on_it_claims_the_day_and_job_run_wraps_the_run(self):
        from models.dashboard import ScheduledJobRun
        self._delta(datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1))
        with mock.patch.object(content, 'content_sync_enabled', return_value=True), \
                mock.patch.object(content, 'scope_cves', return_value=[CVE]):
            first = content.run_nvd_content_sync(self.app, client=FakeClient(records=[_cve()]))
            second = content.run_nvd_content_sync(self.app, client=FakeClient(records=[_cve()]))
        self.assertEqual(first['written'], 1)
        self.assertIsNone(second, 'the day is claimed once')
        runs = self.db.session.query(ScheduledJobRun).filter_by(job_name=content.JOB_NAME).all()
        self.assertEqual([r.status for r in runs], ['success'])

    def test_it_steps_aside_while_the_feed_carries_the_nvd_records(self):
        from models.dashboard import ScheduledJobRun
        client = FakeClient(records=[_cve()])
        with mock.patch.object(content, 'content_sync_enabled', return_value=True), \
                mock.patch('services.intel_feed_service.SECTION_ORDER', ('kev', 'nvd-cve')), \
                mock.patch('services.intel_feed_client.feed_enabled', return_value=True):
            self.assertIsNone(content.run_nvd_content_sync(self.app, client=client))
        self.assertEqual(client.calls, [])
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name=content.JOB_NAME).one()
        self.assertEqual(run.status, 'success', 'a skipped run says the step is alive')

    def test_it_is_the_chain_last_step_and_registered_in_job_health(self):
        from services import intel_chain_service as chain
        from services import job_health_service as health
        from services import schedule
        self.assertEqual(chain.INTEL_CHAIN_STEPS[-1], content.JOB_NAME)
        self.assertEqual(schedule.TIMETABLE['intel_chain_job'].runs[-1], content.JOB_NAME)
        self.assertIn(content.JOB_NAME, health.KNOWN_DAILY_JOBS)
        self.assertIn(content.JOB_NAME, health.CONDITIONAL_JOBS)
        self.assertNotIn(content.JOB_NAME, health.JOB_EXPECTED_INTERVAL_SECONDS)

    def test_the_outbound_path_follows_the_switch_and_the_feed(self):
        from services import outbound_registry as registry
        path = next(p for p in registry.PATHS if p.key == 'nvd_cve_content')
        self.assertEqual(path.destination({}), 'services.nvd.nist.gov')
        self.assertEqual(registry._nvd_cve_content_state({'NVD_CVE_CONTENT_SYNC_ENABLED': 'false'}), registry.OFF)
        with mock.patch('services.nvd_cve_service.feed_carries_nvd_cve', return_value=False):
            self.assertEqual(registry._nvd_cve_content_state({'NVD_CVE_CONTENT_SYNC_ENABLED': 'true'}), registry.ON)
        with mock.patch('services.nvd_cve_service.feed_carries_nvd_cve', return_value=True):
            self.assertEqual(registry._nvd_cve_content_state({'NVD_CVE_CONTENT_SYNC_ENABLED': 'true'}), registry.OFF)


# -- D: the button ---------------------------------------------------------------------------------------------------

class FetchButtonTestCase(_DbCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import User, db
            for uid, role in (('cvp11-admin', 'admin'), ('cvp11-sec', 'sec_admin'), ('cvp11-user', 'user'),
                              ('cvp11-manager', 'manager')):
                user = User(id=uid, name=uid, email=f'{uid}@test.example')
                user.role = role
                db.session.add(user)
            db.session.commit()

    def setUp(self):
        super().setUp()
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.addCleanup(self.app.config.__setitem__, 'WTF_CSRF_ENABLED', False)
        self.app.config['CACHE'].clear()

    def _client(self, uid='cvp11-admin'):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def _press(self, fake, uid='cvp11-admin', cve=CVE, enabled=True, follow=True):
        with mock.patch.object(content, 'content_sync_enabled', return_value=enabled), \
                mock.patch.object(content, 'content_client', return_value=fake):
            return self._client(uid).post(f'/cve/{cve}/fetch-nvd', follow_redirects=follow)

    def _audit(self, action):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    def test_admin_fetches_and_the_page_shows_nvds_content(self):
        fake = FakeClient(records=[_cve(weaknesses=[{'source': 'secalert_us@oracle.com', 'type': 'Primary',
                                                     'description': [{'lang': 'en', 'value': 'CWE-295'}]}])])
        resp = self._press(fake)
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(fake.id_calls(), [[CVE]])
        self.assertIn('is stored and shown below', html)
        self.assertIn(ORACLE_TEXT, html)
        self.assertIn('From NVD', html)
        self.assertIn('9.1', html)
        self.assertIn(V31, html)
        self.assertIn('CWE-295', html)
        self.assertIn('alert-cve-2026-91403.html', html)
        rows = self._audit('nvd_cve_fetched')
        self.assertEqual([(r.user_id, r.target_type, r.target_id) for r in rows], [('cvp11-admin', 'cve', CVE)])
        self.assertIsNotNone(self._stored())

    def test_sec_admin_may_press_it_and_other_roles_may_not(self):
        self.assertEqual(self._press(FakeClient(records=[_cve()]), uid='cvp11-sec').status_code, 200)
        self.assertIsNotNone(self._stored())
        for uid in ('cvp11-user', 'cvp11-manager'):
            with self.subTest(uid=uid):
                fake = FakeClient(records=[_cve()])
                self.assertEqual(self._press(fake, uid=uid, cve='CVE-2026-91404').status_code, 403)
                self.assertEqual(fake.calls, [])
        self.assertIsNone(self._stored('CVE-2026-91404'))

    def test_the_button_is_drawn_for_admin_and_sec_admin_only(self):
        for uid, shown in (('cvp11-admin', True), ('cvp11-sec', True), ('cvp11-user', False)):
            with self.subTest(uid=uid):
                html = self._client(uid).get(f'/cve/{CVE}').data.decode()
                self.assertEqual('data-nvd-fetch' in html, shown)

    def test_the_post_needs_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        fake = FakeClient(records=[_cve()])
        self.assertEqual(self._press(fake, follow=False).status_code, 400)
        self.assertEqual(fake.calls, [])
        self.assertEqual(self._audit('nvd_cve_fetched'), [])

    def test_a_get_or_a_malformed_id_is_refused(self):
        self.assertEqual(self._client().get(f'/cve/{CVE}/fetch-nvd').status_code, 405)
        fake = FakeClient(records=[_cve()])
        for bad in ('cve-2026-91403', 'CVE-26-1', 'GHSA-aaaa-bbbb-cccc'):
            with self.subTest(bad=bad):
                self.assertEqual(self._press(fake, cve=bad, follow=False).status_code, 404)
        self.assertEqual(fake.calls, [])

    def test_switched_off_it_is_refused_and_nothing_is_sent(self):
        fake = FakeClient(records=[_cve()])
        html = self._press(fake, enabled=False).data.decode()
        self.assertIn('Fetching from NVD is off', html)
        self.assertEqual(fake.calls, [])
        self.assertIsNone(self._stored())

    def test_with_the_feed_on_it_is_refused(self):
        fake = FakeClient(records=[_cve()])
        with mock.patch('services.intel_feed_service.SECTION_ORDER', ('kev', 'nvd-cve')), \
                mock.patch('services.intel_feed_client.feed_enabled', return_value=True):
            html = self._press(fake).data.decode()
        self.assertIn('does not contact NVD', html)
        self.assertEqual(fake.calls, [])

    def test_a_second_press_within_the_cooldown_sends_nothing(self):
        fake = FakeClient(records=[_cve()])
        self._press(fake)
        html = self._press(fake).data.decode()
        self.assertIn('a few minutes ago', html)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(len(self._audit('nvd_cve_fetched')), 1)

    def test_nvd_unreachable_is_said_politely_and_audited_with_a_fixed_code(self):
        fake = FakeClient(fail={0: nvd.NvdApiError('http_503', 503, 'Service Unavailable: backend-7 overloaded')})
        html = self._press(fake).data.decode()
        self.assertIn('NVD could not be reached', html)
        self.assertNotIn('backend-7', html)
        rows = self._audit('nvd_cve_fetch_failed')
        self.assertEqual(len(rows), 1)
        self.assertIn('http_503', rows[0].detail)
        self.assertNotIn('backend-7', rows[0].detail, "NVD's own text is not stored")
        self.assertIsNone(self._stored())

    def test_an_id_nvd_does_not_have(self):
        fake = FakeClient(fail={0: nvd.NvdApiError('http_404', 404, 'Invalid cveIds parameter')})
        html = self._press(fake).data.decode()
        self.assertIn('NVD has no record of', html)
        self.assertEqual(len(self._audit('nvd_cve_fetch_not_found')), 1)
        html = self._press(FakeClient(), cve='CVE-2026-91405').data.decode()      # a 200 that does not return it
        self.assertIn('NVD has no record of', html)

    def test_an_unexpected_error_shows_a_reference_and_no_exception_text(self):
        with mock.patch.object(content, 'fetch_one', side_effect=RuntimeError('SECRET-cvp11 statement text')):
            html = self._client().post(f'/cve/{CVE}/fetch-nvd', follow_redirects=True).data.decode()
        self.assertIn('The NVD record could not be fetched.', html)
        self.assertIn('correlation ID', html)
        self.assertNotIn('SECRET-cvp11', html)


if __name__ == '__main__':
    unittest.main()
