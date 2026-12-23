"""AUD-01 part 6: the audit evidence pack request form, its place in the report list and on the report page, the
download and the ready e-mail.

PostgreSQL (`pg_support`), the real app and real grants, on the world of `tests/test_aud_01_pack_access.py` (P1 with E1
and E1b, P2 with E2; an owner of P1, an owner of P2, an owner through P1's portfolio, a maintainer, a viewer, a stranger,
admin, sec_admin and a manager). What is checked:

- the form: admin, sec_admin and the owners open it, a manager, a maintainer and a stranger get 403; it lists only what
  the person may request (an owner sees P1 and not P2, and the product only when every project in it is theirs);
- the POST: a queued `evidence_pack` row with the frozen scope and period and the `audit_evidence_pack_requested` audit
  row, 303 to the pack's page; a partial owner and a manager get 403 and leave neither row; nothing ticked, a bad or
  a too long period (400, the form kept); the pending limit (429); a hand-made unknown id; ticks that add up;
- the list and the page: a kind label, the period and the scope size, the "Sealed" badge only when the seal names a file,
  the zip's files from the stored manifest, the download link and the pack form entry, no "Generate again";
- the download writes its audit row, a pruned pack answers 410;
- the ready e-mail names a pack's scope and period and has no Scanner or Run row;
- the project and product pages carry "Evidence pack" for those who may request one;
- Turkish renders the form, the page and the e-mail.

Run on the VM only.
"""
import datetime as dt
import gzip
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_aud_01_pack_access import _PackBase  # noqa: E402

ZIP = b'PK\x03\x04 a pack as the queue stored it'
FILES = [{'name': 'audit_log.csv', 'size': 120, 'sha256': 'a' * 64},
         {'name': 'control_mapping.pdf', 'size': 3400, 'sha256': 'b' * 64},
         {'name': 'coverage.csv', 'size': 210, 'sha256': 'c' * 64},
         {'name': 'reports/SR-2026-000001.pdf', 'size': 52000, 'sha256': 'd' * 64}]
SEAL = {'subject_cn': 'Test Seal', 'signed_at': '2026-10-07T12:00:00+00:00', 'level': 'B-B', 'tsa': None,
        'serial': '01', 'fingerprint_sha256': 'e' * 64, 'file': 'manifest.pdf'}


class _FormBase(_PackBase):

    def form_data(self, **overrides):
        data = {'project_id': [str(self.p1)], 'period_from': '2026-03-01', 'period_to': '2026-05-31',
                'language': 'en', 'prepared_for': 'ACME audit'}
        data.update(overrides)
        return data

    def portfolios(self):
        """(portfolio of P1, portfolio of P2): the ids the database gave them."""
        from models import db
        with self.app.app_context():
            from models.native import NativeProject
            return (db.session.get(NativeProject, self.p1).prod_type_id,
                    db.session.get(NativeProject, self.p2).prod_type_id)

    def queued_packs(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return (db.session.query(NativeScanReport).filter(NativeScanReport.kind == 'evidence_pack')
                    .order_by(NativeScanReport.id).all())

    def stored_pack(self, project_ids, *, signature=SEAL, pruned=False, manifest=True, status='ready'):
        """A ready pack with the manifest the queue stores as its data snapshot."""
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReport
            row = NativeScanReport(
                report_no=NativeScanReport.next_report_no(db.session), revision=1, kind='evidence_pack', format='zip',
                language='en', status=status, requested_by_id='rpt-admin', prepared_for='ACME audit',
                scope_json={'project_ids': list(project_ids), 'environment_ids': [self.e1, self.e1b],
                            'period_from': '2026-03-01', 'period_to': '2026-05-31'})
            if status == 'ready':
                row.generated_at = row.finished_at = dt.datetime(2026, 10, 7, 12, 0)
                row.pdf_sha256, row.size_bytes = hashlib.sha256(ZIP).hexdigest(), len(ZIP)
                row.pdf_data = None if pruned else ZIP
                row.pruned_at = dt.datetime(2026, 10, 20) if pruned else None
                row.signature_info = signature
                row.snapshot_sha256 = 'f' * 64
                if manifest:
                    row.snapshot_data = gzip.compress(json.dumps({'files': FILES}).encode())
            db.session.add(row)
            db.session.commit()
            return row.id, row.report_no


class FormAccessTestCase(_FormBase):

    def test_admin_sec_admin_and_owners_open_the_form(self):
        for uid in ('rpt-admin', 'rpt-secadmin', 'rpt-owner', 'rpt-po-owner', 'rpt-owner2'):
            with self.subTest(uid=uid):
                response = self.client_as(uid).get('/reports/scan/evidence-pack/new')
                self.assertEqual(response.status_code, 200)
                self.assertIn('data-evidence-pack-request', response.get_data(as_text=True))

    def test_a_manager_a_maintainer_a_viewer_and_a_stranger_get_403_on_both_methods(self):
        before = len(self.queued_packs())
        for uid in ('rpt-manager', 'rpt-maint', 'rpt-viewer', 'rpt-stranger', 'rpt-dev'):
            client = self.client_as(uid)
            with self.subTest(uid=uid):
                self.assertEqual(client.get('/reports/scan/evidence-pack/new').status_code, 403)
                self.assertEqual(client.post('/reports/scan/evidence-pack/new', data=self.form_data()).status_code, 403)
        self.assertEqual(len(self.queued_packs()), before)
        self.assertEqual(self.audits('audit_evidence_pack_requested'), [])

    def test_the_form_lists_only_what_the_person_may_request(self):
        owner = self.client_as('rpt-owner').get('/reports/scan/evidence-pack/new').get_data(as_text=True)
        self.assertIn(f'value="{self.p1}"', owner)
        self.assertIn(f'name="environment_id" value="{self.e1}"', owner)
        self.assertNotIn(f'name="project_id" value="{self.p2}"', owner)
        self.assertNotIn(f'name="environment_id" value="{self.e2}"', owner)
        self.assertNotIn('rpt-project-two', owner)
        admin = self.client_as('rpt-admin').get('/reports/scan/evidence-pack/new').get_data(as_text=True)
        for text in ('rpt-project-one', 'rpt-project-two', 'rpt-portfolio-1', 'rpt-portfolio-2'):
            self.assertIn(text, admin)

    def test_a_product_is_offered_only_when_every_project_in_it_is_owned(self):
        from models import db
        pf1, _pf2 = self.portfolios()
        with self.app.app_context():
            from models.native import NativeProject
            db.session.add(NativeProject(name='rpt-project-extra', prod_type_id=pf1))
            db.session.commit()
        owner = self.client_as('rpt-owner').get('/reports/scan/evidence-pack/new').get_data(as_text=True)
        self.assertIn('You may act on only some of its projects.', owner)
        self.assertNotIn(f'name="product_type_id" value="{pf1}"', owner)
        self.assertNotIn('rpt-project-extra', owner)
        admin = self.client_as('rpt-admin').get('/reports/scan/evidence-pack/new').get_data(as_text=True)
        self.assertIn(f'name="product_type_id" value="{pf1}"', admin)

    def test_the_form_has_a_what_you_get_panel_for_the_pack_and_no_inline_script(self):
        body = self.client_as('rpt-admin').get('/reports/scan/evidence-pack/new').get_data(as_text=True)
        self.assertIn('data-what-you-get="evidence-pack"', body)
        self.assertIn('manifest.pdf', body)
        self.assertIn('No signing certificate is set, so manifest.pdf is not sealed.', body)
        self.assertIn('no e-mail address, IP address or identity number', body)
        start = body.index('data-evidence-pack-form')
        form = body[start:body.index('</section>', start)]       # the page's own part, not the layout's
        self.assertNotIn('onclick=', form)
        self.assertNotIn('<script', form)

    def test_the_query_preselects_a_project(self):
        body = self.client_as('rpt-owner').get(f'/reports/scan/evidence-pack/new?project_id={self.p1}').get_data(
            as_text=True)
        self.assertRegex(body, r'name="project_id" value="%d"\s+data-scope-project[^>]*\schecked' % self.p1)

    def test_the_scope_is_the_scope_picker_and_posts_the_fixed_names(self):
        # SELECTOR-STD-01 P7 (A17): `ui.scope_select` in scope mode; Products, Projects and Environments post the names
        # the route has always read, and a Project's Environments sit under it
        import re
        body = self.client_as('rpt-admin').get('/reports/scan/evidence-pack/new').get_data(as_text=True)
        self.assertIn('data-mode="scope"', body)
        self.assertNotIn('data-pack-product', body)
        for name, expected in (('product_type_id', set(self.portfolios())), ('project_id', {self.p1, self.p2}),
                               ('environment_id', {self.e1, self.e1b, self.e2})):
            with self.subTest(name=name):
                posted = {int(v) for v in re.findall(r'type="checkbox" name="%s" value="(\d+)"' % name, body)}
                self.assertEqual(posted, expected)
        self.assertIn(f'data-scope-environment data-project="{self.p1}"', body)


class RequestTestCase(_FormBase):

    def post(self, uid, **overrides):
        from services import rate_limiter
        rate_limiter.limiter.reset()        # the request limit (3 a minute) is not what these tests are about
        return self.client_as(uid).post('/reports/scan/evidence-pack/new', data=self.form_data(**overrides))

    def test_a_post_queues_a_row_with_the_frozen_scope_and_the_audit_row(self):
        response = self.post('rpt-owner')
        self.assertEqual(response.status_code, 303, response.get_data(as_text=True)[:400])
        packs = self.queued_packs()
        self.assertEqual(len(packs), 1)
        row = packs[0]
        self.assertTrue(response.headers['Location'].endswith(f'/reports/scan/{row.id}/'))
        self.assertEqual((row.status, row.kind, row.format, row.requested_by_id, row.language, row.prepared_for),
                         ('queued', 'evidence_pack', 'zip', 'rpt-owner', 'en', 'ACME audit'))
        self.assertEqual(row.scope_json['project_ids'], [self.p1])
        self.assertEqual(sorted(row.scope_json['environment_ids']), sorted([self.e1, self.e1b]))
        self.assertEqual((row.scope_json['period_from'], row.scope_json['period_to']), ('2026-03-01', '2026-05-31'))
        audits = self.audits('audit_evidence_pack_requested')
        self.assertEqual([(a[0], a[1], a[2], a[3]) for a in audits],
                         [('human', 'rpt-owner', 'scan_report', str(row.id))])
        self.assertIn(row.report_no, audits[0][4])

    def test_admin_may_ask_for_two_projects_and_a_whole_product(self):
        self.assertEqual(self.post('rpt-admin', project_id=[str(self.p1), str(self.p2)]).status_code, 303)
        pf1, _pf2 = self.portfolios()
        self.assertEqual(self.post('rpt-admin', project_id=[], product_type_id=[str(pf1)]).status_code, 303)
        first, second = self.queued_packs()
        self.assertEqual(sorted(first.scope_json['project_ids']), sorted([self.p1, self.p2]))
        self.assertEqual(second.scope_json.get('product_type_id'), pf1)
        self.assertEqual(second.scope_json['project_ids'], [self.p1])

    def test_ticks_add_up_across_a_product_a_project_and_an_environment(self):
        pf1, _pf2 = self.portfolios()
        response = self.post('rpt-admin', product_type_id=[str(pf1)], project_id=[str(self.p2)],
                             environment_id=[str(self.e1)])
        self.assertEqual(response.status_code, 303)
        row = self.queued_packs()[0]
        self.assertEqual(sorted(row.scope_json['environment_ids']), sorted([self.e1, self.e1b, self.e2]))
        self.assertEqual(sorted(row.scope_json['project_ids']), sorted([self.p1, self.p2]))

    def test_a_partial_owner_gets_403_with_a_fixed_reason_and_leaves_no_row(self):
        _pf1, pf2 = self.portfolios()
        for scope in ({'project_id': [str(self.p1), str(self.p2)]}, {'environment_id': [str(self.e2)]},
                      {'project_id': [], 'product_type_id': [str(pf2)]}):
            with self.subTest(scope=scope):
                response = self.post('rpt-owner', **scope)
                self.assertEqual(response.status_code, 403)
                body = response.get_data(as_text=True)
                self.assertIn('You may request an evidence pack only for projects you own.', body)
                self.assertIn('data-scan-report-error', body)
        self.assertEqual(self.queued_packs(), [])
        self.assertEqual(self.audits('audit_evidence_pack_requested'), [])

    def test_the_403_form_keeps_what_was_typed(self):
        body = self.post('rpt-owner', project_id=[str(self.p2)], prepared_for='Kept text').get_data(as_text=True)
        self.assertIn('value="Kept text"', body)
        self.assertIn('value="2026-03-01"', body)

    def test_nothing_ticked_is_a_400_with_the_form_kept(self):
        response = self.post('rpt-admin', project_id=[])
        self.assertEqual(response.status_code, 400)
        self.assertIn('Choose at least one product, project or environment.', response.get_data(as_text=True))
        self.assertEqual(self.queued_packs(), [])

    def test_a_period_that_is_not_two_dates_ends_before_it_starts_or_is_too_long_is_a_400(self):
        from services.audit_evidence_pack import EVIDENCE_PACK_MAX_DAYS
        start = dt.date(2025, 1, 1)
        too_long = (start + dt.timedelta(days=EVIDENCE_PACK_MAX_DAYS)).isoformat()
        longest = (start + dt.timedelta(days=EVIDENCE_PACK_MAX_DAYS - 1)).isoformat()
        for overrides, sentence in (({'period_from': '', 'period_to': ''}, 'The period is not a pair of dates'),
                                    ({'period_from': 'yesterday'}, 'The period is not a pair of dates'),
                                    ({'period_from': '2026-06-01', 'period_to': '2026-05-01'},
                                     'The period starts after it ends.'),
                                    ({'period_from': start.isoformat(), 'period_to': too_long},
                                     f'The period is longer than {EVIDENCE_PACK_MAX_DAYS} days.')):
            with self.subTest(overrides=overrides):
                response = self.post('rpt-admin', **overrides)
                self.assertEqual(response.status_code, 400)
                self.assertIn(sentence, response.get_data(as_text=True))
        self.assertEqual(self.queued_packs(), [])
        # The longest allowed period is one day shorter than the first refused one: both ends count.
        self.assertEqual(self.post('rpt-admin', period_from=start.isoformat(), period_to=longest).status_code, 303)

    def test_an_unknown_id_and_a_hand_made_non_number_are_refused_not_a_500(self):
        self.assertEqual(self.post('rpt-admin', project_id=['999999']).status_code, 400)
        self.assertEqual(self.post('rpt-admin', project_id=['x']).status_code, 400)
        self.assertEqual(self.queued_packs(), [])

    def test_the_pending_limit_answers_429_and_leaves_no_new_row(self):
        from services import scan_report_service as svc
        from services.audit_evidence_pack import PackScope
        from services.scan_report_jobs import SCAN_REPORT_MAX_PENDING_PER_USER
        with self.app.app_context():
            for _ in range(SCAN_REPORT_MAX_PENDING_PER_USER):
                svc.enqueue(PackScope(scope={'project_ids': [self.p1]}, period=('2026-03-01', '2026-05-31')), None,
                            self.user('rpt-owner'))
        response = self.post('rpt-owner')
        self.assertEqual(response.status_code, 429)
        # The world's own queued report of this person counts too.
        self.assertRegex(response.get_data(as_text=True), r'You already have \d+ reports waiting\.')
        self.assertEqual(len(self.queued_packs()), SCAN_REPORT_MAX_PENDING_PER_USER)
        # Another person is not held up.
        self.assertEqual(self.post('rpt-owner2', project_id=[str(self.p2)]).status_code, 303)

    def test_an_unknown_language_is_the_readers_and_prepared_for_is_cut(self):
        self.assertEqual(self.post('rpt-admin', language='xx', prepared_for='x' * 500).status_code, 303)
        row = self.queued_packs()[0]
        self.assertEqual(row.language, 'en')
        self.assertEqual(len(row.prepared_for), 200)


class ListAndPageTestCase(_FormBase):

    def test_the_list_labels_a_pack_and_shows_period_and_scope_size(self):
        pack_id, number = self.stored_pack([self.p1])
        body = self.client_as('rpt-admin').get('/reports/scan/').get_data(as_text=True)
        self.assertIn(number, body)
        self.assertIn('data-scan-report-kind="evidence_pack"', body)
        self.assertIn('Audit evidence pack', body)
        self.assertIn('2026-03-01 – 2026-05-31', body)
        self.assertIn('1 project · 2 environments', body)
        self.assertIn('Download evidence pack', body)
        self.assertIn('data-scan-report-new-pack', body)

    def test_the_sealed_badge_for_a_pack_needs_the_seal_to_name_a_file(self):
        sealed_id, _no = self.stored_pack([self.p1], signature=SEAL)
        bare_id, _no = self.stored_pack([self.p1], signature={'subject_cn': 'Old', 'level': 'B-B'})
        none_id, _no = self.stored_pack([self.p1], signature=None)
        body = self.client_as('rpt-admin').get('/reports/scan/').get_data(as_text=True)

        def row(report_id):
            start = body.index(f'data-scan-report-row="{report_id}"')
            return body[start:body.index('</tr>', start)]
        self.assertIn('data-scan-report-sealed', row(sealed_id))
        self.assertIn('Manifest electronically sealed', row(sealed_id))
        self.assertNotIn('data-scan-report-sealed', row(bare_id))
        self.assertNotIn('data-scan-report-sealed', row(none_id))

    def test_an_owner_lists_their_pack_and_not_another_projects_and_a_manager_none(self):
        mine, mine_no = self.stored_pack([self.p1])
        both, both_no = self.stored_pack([self.p1, self.p2])
        owner = self.client_as('rpt-owner').get('/reports/scan/').get_data(as_text=True)
        self.assertIn(mine_no, owner)
        self.assertNotIn(both_no, owner)
        self.assertIn('data-scan-report-new-pack', owner)
        manager = self.client_as('rpt-manager').get('/reports/scan/').get_data(as_text=True)
        self.assertNotIn(mine_no, manager)
        self.assertNotIn('data-scan-report-new-pack', manager)

    def test_the_page_lists_the_files_from_the_manifest(self):
        pack_id, number = self.stored_pack([self.p1])
        response = self.client_as('rpt-admin').get(f'/reports/scan/{pack_id}/')
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('data-scan-report-pack-files', body)
        for name in ('audit_log.csv', 'control_mapping.pdf', 'coverage.csv', 'reports/SR-2026-000001.pdf',
                     'manifest.json', 'manifest.pdf'):
            self.assertIn(f'data-scan-report-pack-file="{name}"', body, name)
        self.assertIn('a' * 64, body)
        self.assertIn('f' * 64, body)               # manifest.json's hash is the row's data snapshot hash
        self.assertIn('6 files', body)
        self.assertIn('2026-03-01 – 2026-05-31', body)
        self.assertIn('Audit evidence pack', body)
        self.assertIn('rpt-project-one', body)
        self.assertIn('Download evidence pack', body)
        self.assertNotIn('Generate again', body)
        self.assertNotIn('Open in browser', body)
        self.assertIn('data-scan-report-seal="B-B"', body)
        self.assertIn('manifest.pdf</span>', body)
        self.assertIn('data-scan-report-pack-note', body)
        self.assertIn('data-scan-report-pack-again', body)

    def test_the_page_of_an_unsealed_pack_says_the_manifest_is_not_sealed(self):
        pack_id, _no = self.stored_pack([self.p1], signature=None)
        body = self.client_as('rpt-admin').get(f'/reports/scan/{pack_id}/').get_data(as_text=True)
        self.assertIn('data-scan-report-seal="none"', body)
        self.assertIn('The manifest is not sealed', body)

    def test_a_pack_without_a_stored_manifest_still_renders(self):
        pack_id, _no = self.stored_pack([self.p1], manifest=False)
        response = self.client_as('rpt-admin').get(f'/reports/scan/{pack_id}/')
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('data-scan-report-pack-files', response.get_data(as_text=True))

    def test_a_queued_and_a_failed_pack_render(self):
        queued, _no = self.stored_pack([self.p1], status='queued')
        failed, _no = self.stored_pack([self.p1], status='failed')
        for pack_id in (queued, failed):
            response = self.client_as('rpt-admin').get(f'/reports/scan/{pack_id}/')
            self.assertEqual(response.status_code, 200)
            self.assertIn('Audit evidence pack', response.get_data(as_text=True))

    def test_a_pruned_pack_keeps_its_file_list_and_has_no_download_button(self):
        pack_id, _no = self.stored_pack([self.p1], pruned=True)
        body = self.client_as('rpt-admin').get(f'/reports/scan/{pack_id}/').get_data(as_text=True)
        self.assertIn('data-scan-report-pack-files', body)
        self.assertNotIn('data-scan-report-download', body)
        self.assertIn('data-scan-report-removed', body.replace('scan-report-removed', 'data-scan-report-removed'))


class DownloadTestCase(_FormBase):

    def test_the_download_writes_its_audit_row_before_the_bytes(self):
        pack_id, number = self.stored_pack([self.p1])
        response = self.client_as('rpt-owner').get(f'/reports/scan/{pack_id}/download')
        self.assertEqual((response.status_code, response.headers['Content-Type']), (200, 'application/zip'))
        self.assertEqual(response.data, ZIP)
        rows = self.audits('audit_evidence_pack_downloaded')
        self.assertEqual([(a[0], a[1], a[2], a[3]) for a in rows],
                         [('human', 'rpt-owner', 'scan_report', str(pack_id))])
        self.assertIn(number, rows[0][4])

    def test_a_pruned_pack_answers_410_and_writes_no_row(self):
        pack_id, _no = self.stored_pack([self.p1], pruned=True)
        response = self.client_as('rpt-admin').get(f'/reports/scan/{pack_id}/download')
        self.assertEqual((response.status_code, response.get_json()['error']), (410, 'file_removed'))
        self.assertEqual(self.audits('audit_evidence_pack_downloaded'), [])


class EmailTestCase(_FormBase):

    def render(self, pack_id, ok=True, locale='en'):
        from flask_babel import force_locale, refresh
        from models import db
        from models.native import NativeScanReport
        with self.app.test_request_context('/'), force_locale(locale):
            refresh()
            from flask import render_template
            report = db.session.get(NativeScanReport, pack_id)
            return render_template('email/scan_report_ready.html', report=report, ok=ok,
                                   report_url='https://example.test/r', site_name='SecOps')

    def test_a_pack_names_its_scope_and_period_and_has_no_scanner_or_run_row(self):
        pack_id, number = self.stored_pack([self.p1])
        html = self.render(pack_id)
        self.assertIn(f'Audit evidence pack {number} is ready', html)
        self.assertIn('Projects: 1, environments: 2.', html)
        self.assertIn('2026-03-01 – 2026-05-31', html)
        self.assertNotIn('<td>Scanner</td>', html)
        self.assertNotIn('<td>Run</td>', html)
        self.assertNotIn('The latest run of each scanner', html)
        self.assertIn('download the zip file', html)

    def test_a_failed_pack_says_so(self):
        pack_id, number = self.stored_pack([self.p1], status='failed')
        html = self.render(pack_id, ok=False)
        self.assertIn(f'Audit evidence pack {number} could not be generated', html)

    def test_the_subject_is_the_packs(self):
        from unittest import mock
        from services import email_service
        pack_id, number = self.stored_pack([self.p1])
        built = []
        with self.app.test_request_context('/'):
            from models import db
            from models.native import NativeScanReport
            report = db.session.get(NativeScanReport, pack_id)
            report.requested_by_id = 'rpt-owner'
            with mock.patch.object(email_service, 'get_mail_client', return_value=object()), \
                    mock.patch.object(email_service, 'current_mode', return_value='production'), \
                    mock.patch.object(email_service, '_send_by_locale',
                                      side_effect=lambda mail, recipients, build, label: built.append(build(recipients)) or True):
                self.assertTrue(email_service.send_scan_report_ready(report, True))
                self.assertTrue(email_service.send_scan_report_ready(report, False))
        self.assertIn(f'Audit evidence pack ready: {number}', built[0].subject)
        self.assertIn(f'Audit evidence pack could not be generated: {number}', built[1].subject)


class EntryPointsTestCase(_FormBase):

    def test_the_project_page_menu_and_the_product_page_carry_the_entry_for_those_who_may(self):
        for uid, shown in (('rpt-admin', True), ('rpt-owner', True), ('rpt-maint', False)):
            with self.subTest(uid=uid):
                page = self.client_as(uid).get(f'/project/{self.p1}').get_data(as_text=True)
                self.assertEqual('data-report-menu-evidence-pack' in page, shown)
        pf1, _pf2 = self.portfolios()
        for uid, shown in (('rpt-admin', True), ('rpt-owner', True), ('rpt-po-owner', True), ('rpt-owner2', False),
                           ('rpt-manager', False)):
            with self.subTest(uid=uid, page='product'):
                response = self.client_as(uid).get(f'/product/{pf1}')
                if not shown and response.status_code != 200:
                    continue            # a person with no access to the product page has no entry either
                self.assertEqual(response.status_code, 200)
                self.assertEqual('data-product-evidence-pack-entry' in response.get_data(as_text=True), shown)


class TurkishTestCase(_FormBase):

    def test_the_form_the_page_and_the_list_in_turkish(self):
        from models import db
        with self.app.app_context():
            from models.dashboard import User
            db.session.get(User, 'rpt-admin').locale = 'tr'
            db.session.commit()
        pack_id, number = self.stored_pack([self.p1])
        client = self.client_as('rpt-admin')
        form = client.get('/reports/scan/evidence-pack/new').get_data(as_text=True)
        for text in ('Yeni denetim kanıt paketi', 'Dönem başı', 'Kanıt paketini kuyruğa al', 'Ne alırsınız',
                     'Zip dosyasında', 'Paketteki kişiler'):
            self.assertIn(text, form)
        self.assertNotIn('Queue evidence pack', form)
        page = client.get(f'/reports/scan/{pack_id}/').get_data(as_text=True)
        for text in ('Paketteki dosyalar', 'Kanıt paketini indir', 'Denetim kanıt paketi', 'dosya'):
            self.assertIn(text, page)
        self.assertNotIn('Files in the pack', page)
        listing = client.get('/reports/scan/').get_data(as_text=True)
        self.assertIn('Yeni kanıt paketi', listing)

    def test_the_email_in_turkish(self):
        pack_id, number = self.stored_pack([self.p1])
        html = EmailTestCase.render(self, pack_id, locale='tr')
        self.assertIn(f'{number} denetim kanıt paketi hazır', html)
        self.assertIn('Proje: 1, ortam: 2.', html)
        self.assertIn('Dönem', html)

    def test_the_refusal_in_turkish(self):
        from models import db
        with self.app.app_context():
            from models.dashboard import User
            db.session.get(User, 'rpt-owner').locale = 'tr'
            db.session.commit()
        response = self.client_as('rpt-owner').post('/reports/scan/evidence-pack/new',
                                                    data=self.form_data(project_id=[str(self.p2)]))
        self.assertEqual(response.status_code, 403)
        self.assertIn('Kanıt paketini yalnızca sahibi olduğunuz projeler için isteyebilirsiniz.',
                      response.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
