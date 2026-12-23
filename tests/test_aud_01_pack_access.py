"""AUD-01 part 5, K3 and K12: who may request, list, open and download an audit evidence pack, and what a download leaves.

PostgreSQL (`pg_support`), the real app and real grants, on the world of `tests/test_rpt_01_scan_report_routes.py`: two
projects (P1 with environments E1 and E1b, P2 with E2), an owner of P1, an owner of P2, an owner of P1's portfolio, a
maintainer, a developer, a viewer, a stranger, admin and sec_admin; a manager is added here. What is checked:

- the rule (`scan_report_access.may_request_evidence_pack`): admin and sec_admin for any non-empty scope; anyone else
  only as owner of every project in it (a portfolio grant counts through the projects it reaches); a partial owner, the
  lower grants, a stranger, a manager and nobody are no; an empty scope is no for everyone;
- the request (`scan_report_service.enqueue` of a `PackScope`): a partial owner gets `PackAccessDenied` and leaves no
  row and no audit row; an empty or unknown scope is a `PackScopeError`; an allowed one is queued;
- the endpoints: a pack a person may not open answers exactly as a missing report (404) on the page, the status, the
  download and the preview; a manager does not open a pack although a manager opens every other report; the list
  (`list_scope`) holds the packs a person may open, a manager's leaves them out;
- the download: `application/zip`, one `audit_evidence_pack_downloaded` row by the person (K12), none for a refusal, a
  removed file (410) or a preview (409), and never the `scan_report_downloaded` row;
- the verification page: the zip's SHA-256 matches (also a file over the 25 MB a report may be), a person who may not
  open the pack learns only "not the report issued", and the seal band names `manifest.pdf`.

Run on the VM only.
"""
import hashlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_rpt_01_scan_report_routes import _Base  # noqa: E402

ZIP = b'PK\x03\x04 a pack as the queue stored it'
EVERYONE = ('rpt-admin', 'rpt-secadmin', 'rpt-owner', 'rpt-po-owner', 'rpt-maint', 'rpt-dev', 'rpt-viewer',
            'rpt-stranger', 'rpt-owner2', 'rpt-manager')


class _PackBase(_Base):

    def world(self, db):
        super().world(db)
        from models.dashboard import User
        manager = User(id='rpt-manager', name='Rpt Manager', email='rpt-manager@example.com')
        manager.role = 'manager'
        manager.locale = 'en'
        db.session.add(manager)
        db.session.commit()

    def user(self, uid):
        from models import db
        from models.dashboard import User
        return db.session.get(User, uid)

    def pack(self, project_ids, *, status='ready', body=ZIP, pruned=False, signature=None):
        """A pack row as the queue leaves it: no environment, no project, the frozen project ids."""
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReport
            row = NativeScanReport(
                report_no=NativeScanReport.next_report_no(db.session), revision=1, kind='evidence_pack', format='zip',
                language='en', status=status, requested_by_id='rpt-admin',
                scope_json={'project_ids': list(project_ids), 'environment_ids': [], 'period_from': '2026-03-01',
                            'period_to': '2026-05-31'})
            if status == 'ready':
                import datetime as dt
                row.generated_at = row.finished_at = dt.datetime(2026, 10, 7, 12, 0)
                row.pdf_sha256, row.size_bytes = hashlib.sha256(body).hexdigest(), len(body)
                row.pdf_data = None if pruned else body
                row.pruned_at = dt.datetime(2026, 10, 20) if pruned else None
                row.signature_info = signature
            db.session.add(row)
            db.session.commit()
            return row.id, row.report_no, row.pdf_sha256


class RuleTestCase(_PackBase):

    def may(self, uid, project_ids):
        from services.scan_report_access import may_request_evidence_pack
        with self.app.app_context():
            return may_request_evidence_pack(self.user(uid), project_ids)

    def test_one_owned_project_admin_sec_admin_and_the_owners_through_a_project_or_the_portfolio(self):
        allowed = {'rpt-admin', 'rpt-secadmin', 'rpt-owner', 'rpt-po-owner'}
        for uid in EVERYONE:
            with self.subTest(uid=uid):
                self.assertEqual(self.may(uid, [self.p1]), uid in allowed)

    def test_owning_some_of_the_projects_is_never_enough(self):
        for uid in EVERYONE:
            with self.subTest(uid=uid):
                self.assertEqual(self.may(uid, [self.p1, self.p2]), uid in ('rpt-admin', 'rpt-secadmin'))

    def test_an_empty_scope_is_no_for_everyone_and_so_is_nobody(self):
        from services.scan_report_access import may_request_evidence_pack
        for uid in EVERYONE:
            with self.subTest(uid=uid):
                self.assertFalse(self.may(uid, []))
                self.assertFalse(self.may(uid, None))
        self.assertFalse(may_request_evidence_pack(None, [self.p1]))

    def test_the_rule_is_the_same_for_opening_a_stored_pack(self):
        from services.scan_report_access import may_open_report
        from models.native import NativeScanReport
        both, _no, _sha = self.pack([self.p1, self.p2])
        one, _no, _sha = self.pack([self.p1])
        with self.app.app_context():
            from models import db
            for uid in EVERYONE:
                with self.subTest(uid=uid):
                    user = self.user(uid)
                    self.assertEqual(may_open_report(user, db.session.get(NativeScanReport, both)),
                                     uid in ('rpt-admin', 'rpt-secadmin'))
                    self.assertEqual(may_open_report(user, db.session.get(NativeScanReport, one)),
                                     uid in ('rpt-admin', 'rpt-secadmin', 'rpt-owner', 'rpt-po-owner'))
            # A pack that froze no readable project list is open to nobody, an administrator included.
            broken, _no, _sha = self.pack([])
            for uid in ('rpt-admin', 'rpt-owner'):
                self.assertFalse(may_open_report(self.user(uid), db.session.get(NativeScanReport, broken)))


class RequestTestCase(_PackBase):

    def request(self, uid, scope):
        from services import scan_report_service as svc
        from services.audit_evidence_pack import PackScope
        with self.app.app_context():
            return svc.enqueue(PackScope(scope=scope, period=('2026-03-01', '2026-05-31')), None, self.user(uid)).id

    def test_a_partial_owner_is_refused_and_leaves_no_row_and_no_audit_row(self):
        from services.audit_evidence_pack import PackAccessDenied
        before = self.count_reports()
        for uid, scope in (('rpt-owner', {'project_ids': [self.p1, self.p2]}),
                           ('rpt-owner', {'environment_ids': [self.e1, self.e2]}),
                           ('rpt-owner2', {'project_ids': [self.p1]}),
                           ('rpt-maint', {'project_ids': [self.p1]}),
                           ('rpt-manager', {'project_ids': [self.p1]})):
            with self.subTest(uid=uid, scope=scope):
                with self.assertRaises(PackAccessDenied):
                    self.request(uid, scope)
        self.assertEqual(self.count_reports(), before)
        self.assertEqual(self.audits('audit_evidence_pack_requested'), [])

    def test_an_empty_or_unknown_scope_is_refused_for_everyone(self):
        from services.audit_evidence_pack import PackScopeError
        for uid in ('rpt-admin', 'rpt-owner'):
            for scope in ({}, {'project_ids': []}, {'environment_ids': []}, {'project_ids': [999999]}):
                with self.subTest(uid=uid, scope=scope):
                    with self.assertRaises(PackScopeError):
                        self.request(uid, scope)
        self.assertEqual(self.audits('audit_evidence_pack_requested'), [])

    def test_owners_and_administrators_are_queued_with_the_audit_row_in_the_same_transaction(self):
        for uid, scope in (('rpt-owner', {'project_ids': [self.p1]}),
                           ('rpt-po-owner', {'environment_ids': [self.e1, self.e1b]}),
                           ('rpt-secadmin', {'project_ids': [self.p1, self.p2]})):
            with self.subTest(uid=uid):
                report_id = self.request(uid, scope)
                with self.app.app_context():
                    from models import db
                    from models.native import NativeScanReport
                    row = db.session.get(NativeScanReport, report_id)
                    self.assertEqual((row.status, row.kind, row.format, row.requested_by_id),
                                     ('queued', 'evidence_pack', 'zip', uid))
        rows = self.audits('audit_evidence_pack_requested')
        self.assertEqual([(a[0], a[1]) for a in rows], [('human', 'rpt-owner'), ('human', 'rpt-po-owner'),
                                                        ('human', 'rpt-secadmin')])


class EndpointTestCase(_PackBase):

    def setUp(self):
        super().setUp()
        self.both, self.both_no, self.both_sha = self.pack([self.p1, self.p2])
        self.one, self.one_no, self.one_sha = self.pack([self.p1])

    def test_a_pack_a_person_may_not_open_answers_as_a_missing_report_everywhere(self):
        for uid in ('rpt-owner', 'rpt-po-owner', 'rpt-owner2', 'rpt-maint', 'rpt-stranger', 'rpt-manager'):
            client = self.client_as(uid)
            for path in ('', 'status', 'download', 'preview'):
                with self.subTest(uid=uid, path=path, pack='both'):
                    self.assertHidden(client.get(f'/reports/scan/{self.both}/{path}'))
        for uid in ('rpt-owner2', 'rpt-maint', 'rpt-viewer', 'rpt-stranger', 'rpt-manager'):
            client = self.client_as(uid)
            for path in ('', 'status', 'download', 'preview'):
                with self.subTest(uid=uid, path=path, pack='one'):
                    self.assertHidden(client.get(f'/reports/scan/{self.one}/{path}'))
        self.assertEqual(self.audits('audit_evidence_pack_downloaded'), [])

    def test_a_manager_opens_every_other_report_but_no_pack(self):
        client = self.client_as('rpt-manager')
        self.assertEqual(client.get(f'/reports/scan/{self.r3}/download').status_code, 200)
        self.assertHidden(client.get(f'/reports/scan/{self.one}/download'))

    def test_the_download_is_a_zip_and_leaves_one_audit_row_by_the_person(self):
        for uid, pack_id, number in (('rpt-admin', self.both, self.both_no), ('rpt-secadmin', self.both, self.both_no),
                                     ('rpt-owner', self.one, self.one_no), ('rpt-po-owner', self.one, self.one_no)):
            with self.subTest(uid=uid):
                response = self.client_as(uid).get(f'/reports/scan/{pack_id}/download')
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers['Content-Type'], 'application/zip')
                self.assertEqual(response.data, ZIP)
                self.assertIn(f'{number}.zip', response.headers['Content-Disposition'])
                self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        rows = self.audits('audit_evidence_pack_downloaded')
        self.assertEqual([(a[0], a[1], a[2], a[3]) for a in rows],
                         [('human', 'rpt-admin', 'scan_report', str(self.both)),
                          ('human', 'rpt-secadmin', 'scan_report', str(self.both)),
                          ('human', 'rpt-owner', 'scan_report', str(self.one)),
                          ('human', 'rpt-po-owner', 'scan_report', str(self.one))])
        self.assertIn(self.one_no, rows[-1][4])
        self.assertEqual(self.audits('scan_report_downloaded'), [])

    def test_a_preview_a_removed_file_and_a_pack_not_ready_leave_no_download_row(self):
        admin = self.client_as('rpt-admin')
        response = admin.get(f'/reports/scan/{self.one}/preview')
        self.assertEqual((response.status_code, response.get_json()['error']), (409, 'not_previewable'))
        gone, _no, _sha = self.pack([self.p1], pruned=True)
        response = admin.get(f'/reports/scan/{gone}/download')
        self.assertEqual((response.status_code, response.get_json()['error']), (410, 'file_removed'))
        waiting, _no, _sha = self.pack([self.p1], status='queued')
        self.assertEqual(admin.get(f'/reports/scan/{waiting}/download').status_code, 409)
        self.assertEqual(self.audits('audit_evidence_pack_downloaded'), [])

    def test_the_list_holds_the_packs_a_person_may_open_and_a_manager_none(self):
        from routes.reports import _scan_report_rows
        from services.scan_report_access import list_scope, may_see_packs
        with self.app.app_context():
            def ids(uid):
                user = self.user(uid)
                rows, _total = _scan_report_rows(list_scope(user), with_packs=may_see_packs(user))
                return {r.id for r in rows}
            packs = {self.both, self.one}
            self.assertTrue(packs <= ids('rpt-admin') and packs <= ids('rpt-secadmin'))
            self.assertEqual(ids('rpt-owner') & packs, {self.one})
            self.assertEqual(ids('rpt-po-owner') & packs, {self.one})
            for uid in ('rpt-owner2', 'rpt-maint', 'rpt-viewer', 'rpt-stranger'):
                self.assertEqual(ids(uid) & packs, set(), uid)
            manager = ids('rpt-manager')
            self.assertEqual(manager & packs, set())
            self.assertIn(self.r3, manager)          # a manager still lists every other report

    def test_verify_matches_the_zip_hash_and_the_seal_band_names_the_manifest(self):
        seal = {'subject_cn': 'Test Seal', 'signed_at': '2026-10-07T12:00:00+00:00', 'level': 'B-B',
                'file': 'manifest.pdf'}
        sealed, number, sha = self.pack([self.p1], signature=seal)
        client = self.client_as('rpt-admin')
        page = client.post('/reports/scan/verify', data={'report_no': number, 'sha256': sha})
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn('scan-report-verify-match', body)
        self.assertIn('Audit evidence pack', body)
        self.assertIn('The manifest.pdf in this pack is sealed by Test Seal', body)
        wrong = client.post('/reports/scan/verify', data={'report_no': number, 'sha256': '0' * 64})
        self.assertIn('scan-report-verify-mismatch', wrong.get_data(as_text=True))
        del sealed

    def test_a_person_who_may_not_open_the_pack_learns_only_that_it_is_not_the_file_issued(self):
        _id, number, sha = self.both, self.both_no, self.both_sha
        body = self.client_as('rpt-owner').post('/reports/scan/verify',
                                                data={'report_no': number, 'sha256': sha}).get_data(as_text=True)
        self.assertIn('scan-report-verify-match', body)          # the hash is the stored one: that is all it says
        self.assertNotIn('Audit evidence pack', body)
        self.assertNotIn('manifest.pdf', body)
        unknown = self.client_as('rpt-owner').post('/reports/scan/verify',
                                                   data={'report_no': 'SR-2026-999999', 'sha256': sha})
        self.assertIn('scan-report-verify-mismatch', unknown.get_data(as_text=True))

    def test_a_pack_larger_than_a_report_may_be_is_still_verified_from_the_file(self):
        from services.scan_report_jobs import SCAN_REPORT_MAX_FILE_BYTES
        body = b'\0' * (SCAN_REPORT_MAX_FILE_BYTES + 1024)
        _id, number, sha = self.pack([self.p1], body=body)
        response = self.client_as('rpt-admin').post(
            '/reports/scan/verify', data={'report_no': number, 'file': (io.BytesIO(body), 'pack.zip')},
            content_type='multipart/form-data')
        text = response.get_data(as_text=True)
        self.assertIn('scan-report-verify-match', text)
        self.assertNotIn('larger than any stored report', text)


if __name__ == '__main__':
    unittest.main()
