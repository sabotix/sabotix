"""AUD-01 part 4: the evidence pack's collector and builder (`services/audit_evidence_pack.py`).

PostgreSQL (`pg_support`), the real models. What is checked: the period rule of every kind of row (coverage, SLA,
risk acceptances, false positives, audit rows, reports); the scope (a project of the scope, one outside it, a project
report that also describes an environment outside it); that no e-mail address, IP address or identity number is in
any file, whatever a person typed into a name, a justification or an audit detail; that a removed report is listed in
the manifest with the hash it had; that every limit raises `PackTooLarge` with its narrowing hint; and that the
manifest's hashes are those of the files in the zip.
"""
import io
import json
import os
import re
import sys
import zipfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.aud_pack_support import GITLEAKS, TRIVY, PackBase, at  # noqa: E402

EMAIL = re.compile(r'[\w.+-]+@[\w-]+\.[\w.-]+')
IPV4 = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}\b')


def zip_files(built):
    with zipfile.ZipFile(io.BytesIO(built.data)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def table(blob):
    """A CSV file as a list of rows (the header first)."""
    import csv
    return list(csv.reader(io.StringIO(blob.decode('utf-8-sig'), newline='')))


class CoveragePeriodTest(PackBase):

    def test_the_period_decides_what_counts_and_the_state_is_the_one_at_its_end(self):
        # Main: scans before, in and after the period; Staging: only an old scan and a refused Gitleaks run.
        for day in ('2026-02-10', '2026-04-10', '2026-05-20', '2026-06-15'):
            self.scan(self.env1, TRIVY, day)
        self.scan(self.env2, TRIVY, '2026-02-10')
        self.scan(self.env2, GITLEAKS, '2026-05-01', status='incomplete')
        pack = self.collect({'project_ids': [self.project1]})
        cells = {(r['environment'], r['category']): r for r in pack['coverage']}
        sca = cells[('Main', 'SCA')]
        self.assertEqual((sca['runs_in_period'], sca['first_in_period'], sca['last_in_period']),
                         (2, '2026-04-10', '2026-05-20'))
        self.assertEqual((sca['status'], sca['last_success']), ('current', '2026-05-20'))
        self.assertEqual(cells[('Main', 'Secrets')]['status'], 'none')
        stale = cells[('Staging', 'SCA')]
        self.assertEqual((stale['runs_in_period'], stale['status'], stale['last_success']), (0, 'stale', '2026-02-10'))
        failed = cells[('Staging', 'Secrets')]
        self.assertEqual((failed['status'], failed['attempt_status']), ('failed', 'incomplete'))
        self.assertEqual(failed['runs_in_period'], 0)
        # IaC is shown only where it says something; the others always.
        self.assertNotIn('IaC', {r['category'] for r in pack['coverage']})

    def test_the_csv_gives_the_scan_coverage_pages_reason(self):
        from services import audit_evidence_pack as ep
        self.scan(self.env2, TRIVY, '2026-02-10')
        rows = ep.coverage_rows(self.collect({'environment_ids': [self.env2]}))
        header, body = rows[0], {(r[1], r[2]): r for r in rows[1:]}
        why = header.index('Why it is not current')
        self.assertIn('older than 30 days', body[('Staging', 'SCA')][why])
        self.assertIn('No scan of this category exists', body[('Staging', 'Secrets')][why])
        self.assertEqual(body[('Staging', 'SAST')][why], '')


class SlaPeriodTest(PackBase):

    def setUp(self):
        super().setUp()
        from models.native import SLAInstanceConfig
        for severity in ('Critical', 'High', 'Medium', 'Low', 'Info'):
            row = SLAInstanceConfig.query.filter_by(severity=severity).first() or SLAInstanceConfig(
                severity=severity, days=30)
            row.enabled = True
            self.db.session.add(row)
        self.db.session.commit()

    def test_a_severity_whose_policy_is_off_has_nothing_overdue(self):
        from models.native import SLAInstanceConfig
        self.finding(self.env1, 'Low', opened='2026-04-01', sla='2026-04-15')
        SLAInstanceConfig.query.filter_by(severity='Low').update({'enabled': False})
        self.db.session.commit()
        low = {r['severity']: r for r in self.collect({'environment_ids': [self.env1]})['sla']}['Low']
        self.assertEqual((low['opened'], low['overdue_at_end']), (1, 0))

    def test_opened_closed_in_sla_and_overdue_follow_the_period(self):
        e = self.env1
        self.finding(e, 'High', opened='2026-02-01', sla='2026-03-01')                      # before; overdue, still open
        self.finding(e, 'High', opened='2026-03-10', sla='2026-05-31')                      # opened in; deadline = last day
        self.finding(e, 'High', opened='2026-03-15', mitigated='2026-04-01', sla='2026-04-10')   # closed within SLA
        self.finding(e, 'High', opened='2026-03-15', mitigated='2026-04-20', sla='2026-04-10')   # closed late
        self.finding(e, 'High', opened='2026-03-15', mitigated='2026-05-01')                     # closed, no deadline
        self.finding(e, 'High', opened='2026-01-15', mitigated='2026-02-20', sla='2026-02-28')   # closed before: not in
        self.finding(e, 'High', opened='2026-06-10')                                             # opened after: not in
        self.finding(e, 'High', opened='2026-04-01', duplicate=True)                             # a duplicate is no finding
        self.finding(e, 'High', opened='2026-04-01', mitigated='2026-04-02', false_p=True)       # not a closure
        self.finding(e, 'Low', opened='2026-04-01', sla='2026-04-15')                            # overdue, Low
        self.finding(self.env3, 'High', opened='2026-04-01')                                     # outside the scope
        pack = self.collect({'environment_ids': [e]})
        by_severity = {r['severity']: r for r in pack['sla']}
        self.assertEqual(list(by_severity), ['Critical', 'High', 'Medium', 'Low', 'Info'])
        high = by_severity['High']
        # opened in the period: the 2nd, 3rd, 4th, 5th and the false positive (a false positive was opened)
        self.assertEqual(high['opened'], 5)
        self.assertEqual((high['closed'], high['closed_in_sla'], high['closed_late'], high['closed_no_sla']),
                         (3, 1, 1, 1))
        self.assertEqual(high['overdue_at_end'], 1)
        self.assertEqual((by_severity['Low']['opened'], by_severity['Low']['overdue_at_end']), (1, 1))
        self.assertEqual(by_severity['Critical'], {'severity': 'Critical', 'opened': 0, 'closed': 0,
                                                   'closed_in_sla': 0, 'closed_late': 0, 'closed_no_sla': 0,
                                                   'overdue_at_end': 0})


class DecisionPeriodTest(PackBase):

    def test_risk_acceptances_in_the_period_or_in_force_at_its_end(self):
        e = self.env1
        f = [self.finding(e) for _ in range(3)]
        self.risk_acceptance(f[:2], name='created-before-approved-in', created='2026-02-01', approved='2026-04-03',
                             expires='2026-12-31')
        self.risk_acceptance(f[:1], name='pending-in', created='2026-04-10', status='pending')
        self.risk_acceptance(f[:1], name='rejected-in', created='2026-02-01', status='rejected', rejected='2026-03-15')
        self.risk_acceptance(f[:1], name='in-force-from-before', created='2025-12-01', approved='2025-12-02',
                             expires='2026-12-31')
        self.risk_acceptance(f[:1], name='expired-before-the-end', created='2025-12-01', approved='2025-12-02',
                             expires='2026-04-30')
        self.risk_acceptance(f[:1], name='after-the-period', created='2026-06-10', approved='2026-06-11')
        self.risk_acceptance([self.finding(self.env3)], name='other-project', created='2026-04-02')
        rows = {r['name']: r for r in self.collect({'project_ids': [self.project1]})['risk_acceptances']}
        self.assertEqual(sorted(rows), ['created-before-approved-in', 'in-force-from-before', 'pending-in',
                                        'rejected-in'])
        first = rows['created-before-approved-in']
        self.assertEqual((first['events'], first['findings_in_scope']),
                         (['approved', 'in_force_at_period_end'], 2))
        self.assertEqual((first['requested_by'], first['requested_by_role']), ('Alice Analyst', 'user'))
        self.assertEqual((first['decided_by'], first['decided_by_role']), ('Bob Approver', 'sec_admin'))
        self.assertEqual(rows['pending-in']['events'], ['requested'])
        self.assertEqual(rows['rejected-in']['events'], ['rejected'])
        self.assertEqual(rows['rejected-in']['decided_by'], 'Bob Approver')
        self.assertEqual(rows['in-force-from-before']['events'], ['in_force_at_period_end'])
        self.assertTrue(rows['in-force-from-before']['in_force_at_period_end'])

    def test_the_proof_and_the_recommendation_are_not_in_any_file(self):
        from services import audit_evidence_pack as ep
        self.risk_acceptance([self.finding(self.env1)], name='with-proof')
        files = ep.build_zip(self.collect()).files
        for blob in files.values():
            self.assertNotIn(b'PROOF-SECRET', blob)
            self.assertNotIn(b'RECOMMENDATION-SECRET', blob)

    def test_false_positives_given_or_withdrawn_in_the_period(self):
        e = self.env1
        self.false_positive([self.finding(e)], name='given-in', created='2026-04-05')
        self.false_positive([self.finding(e)], name='given-before-withdrawn-in', created='2026-01-05',
                            retired='2026-05-05')
        self.false_positive([self.finding(e)], name='given-before-still-in-force', created='2026-01-05')
        self.false_positive([self.finding(e)], name='given-and-withdrawn-before', created='2026-01-05',
                            retired='2026-02-05')
        self.false_positive([self.finding(e)], name='given-after', created='2026-07-05')
        self.false_positive([self.finding(self.env3)], name='other-project', created='2026-04-05')
        rows = {r['name']: r for r in self.collect({'project_ids': [self.project1]})['false_positives']}
        self.assertEqual(sorted(rows), ['given-before-withdrawn-in', 'given-in'])
        self.assertEqual(rows['given-in']['events'], ['given'])
        self.assertTrue(rows['given-in']['in_force_at_period_end'])
        withdrawn = rows['given-before-withdrawn-in']
        self.assertEqual(withdrawn['events'], ['withdrawn'])
        self.assertFalse(withdrawn['in_force_at_period_end'])
        self.assertEqual((withdrawn['withdrawn_by'], withdrawn['withdrawn_by_role']), ('Bob Approver', 'sec_admin'))
        self.assertEqual((rows['given-in']['decided_by'], rows['given-in']['findings_in_scope']),
                         ('Alice Analyst', 1))

    def test_a_person_without_an_account_has_a_name_and_no_role(self):
        self.false_positive([self.finding(self.env1)], name='by-carol', decider='carol')
        (row,) = self.collect({'project_ids': [self.project1]})['false_positives']
        self.assertEqual((row['decided_by'], row['decided_by_role']), ('Carol NoAccount', ''))


class AuditPeriodTest(PackBase):

    def test_period_scope_and_actions(self):
        e1, e3 = self.finding(self.env1), self.finding(self.env3)
        self.audit('mark_false_positive', '2026-04-10', target_id=e1)                       # in
        self.audit('status_change', '2026-03-01', target_id=e1)                              # first day, 00:00..: in
        self.audit('status_change', '2026-05-31', target_id=e1)                              # last day: in
        self.audit('status_change', '2026-02-28', target_id=e1)                              # before
        self.audit('status_change', '2026-06-01', target_id=e1)                              # after
        self.audit('login', '2026-04-10', target_id=e1)                                      # not an evidence action
        self.audit('mark_false_positive', '2026-04-10', target_id=e3)                        # other project
        self.audit('sbom_export', '2026-04-11', target_type='environment', target_id=self.env1)
        self.audit('sbom_export', '2026-04-11', target_type='environment', target_id=self.env3)
        self.audit('bulk_risk_acceptance', '2026-04-11', target_type='risk_acceptance')      # names no scope
        ra = self.risk_acceptance([e1], name='ra')
        self.audit('risk_acceptance_approved', '2026-04-12', target_type='risk_acceptance', target_id=ra)
        report = self.report('SR-2026-9', '2026-04-15', env=self.env1)
        self.audit('scan_report_downloaded', '2026-04-16', target_type='scan_report', target_id=report)
        rows = self.collect({'environment_ids': [self.env1]})['audit']
        found = sorted((r['action'], r['timestamp'][:10], r['target_type']) for r in rows)
        self.assertEqual(found, [
            ('mark_false_positive', '2026-04-10', 'finding'),
            ('risk_acceptance_approved', '2026-04-12', 'risk_acceptance'),
            ('sbom_export', '2026-04-11', 'environment'),
            ('scan_report_downloaded', '2026-04-16', 'scan_report'),
            ('status_change', '2026-03-01', 'finding'),
            ('status_change', '2026-05-31', 'finding'),
        ])
        self.assertEqual([r['timestamp'] for r in rows], sorted(r['timestamp'] for r in rows))

    def test_the_columns_are_the_ones_of_k4(self):
        from services import audit_evidence_pack as ep
        self.audit('status_change', '2026-04-10', target_id=self.finding(self.env1))
        rows = ep.audit_rows(self.collect({'environment_ids': [self.env1]}))
        self.assertEqual(rows[0], ['Timestamp (UTC)', 'Actor type', 'Actor name', 'Actor role', 'Action',
                                   'Target type', 'Target ID', 'Detail'])
        self.assertEqual(len(rows), 2)


class ReportPeriodTest(PackBase):

    def test_ready_pdf_reports_of_the_scope_made_in_the_period(self):
        self.report('SR-2026-1', '2026-04-10', env=self.env1)                                # in
        self.report('SR-2026-2', '2026-02-10', env=self.env1)                                # before
        self.report('SR-2026-3', '2026-06-10', env=self.env1)                                # after
        self.report('SR-2026-4', '2026-04-10', env=self.env1, status='failed')               # not ready
        self.report('SR-2026-5', '2026-04-10', env=self.env1, fmt='docx')                    # not a PDF
        self.report('SR-2026-6', '2026-04-10', env=self.env3)                                # other project
        self.report('SR-2026-7', '2026-04-11', env=self.env1, kind='delta')                  # in, a comparison
        pack = self.collect({'environment_ids': [self.env1]})
        self.assertEqual([r['report_no'] for r in pack['reports']], ['SR-2026-1', 'SR-2026-7'])
        self.assertEqual(sorted(pack['report_files']), ['reports/SR-2026-1.pdf', 'reports/SR-2026-7.pdf'])
        self.assertEqual([e['name'] for e in pack['environments_without_report']], [])

    def test_an_environment_without_a_report_is_named(self):
        self.report('SR-2026-1', '2026-04-10', env=self.env1)
        pack = self.collect({'project_ids': [self.project1, self.project2]})
        self.assertEqual(sorted((e['project'], e['name']) for e in pack['environments_without_report']),
                         [('pack-one', 'Staging'), ('pack-two', 'Main')])

    def test_a_project_report_belongs_only_when_all_it_describes_is_in_the_scope(self):
        frozen = {'environment_ids': [self.env1, self.env2], 'project_ids': [self.project1]}
        self.report('SR-2026-1', '2026-04-10', project=self.project1, kind='project', scope_json=frozen)
        self.assertEqual([r['report_no'] for r in self.collect({'project_ids': [self.project1]})['reports']],
                         ['SR-2026-1'])
        self.assertEqual(self.collect({'environment_ids': [self.env1]})['reports'], [])
        # it covers both environments, so neither is "without a report"
        pack = self.collect({'project_ids': [self.project1]})
        self.assertEqual(pack['environments_without_report'], [])

    def test_a_portfolio_report_of_the_scopes_portfolio(self):
        frozen = {'environment_ids': [self.env1, self.env2, self.env3]}
        self.report('SR-2026-1', '2026-04-10', kind='portfolio', product_type=self.portfolio, scope_json=frozen)
        pack = self.collect({'product_type_id': self.portfolio})
        self.assertEqual([r['report_no'] for r in pack['reports']], ['SR-2026-1'])
        self.assertEqual(pack['scope']['product_type'], {'id': self.portfolio, 'name': 'PackPortfolio'})
        self.assertEqual(self.collect({'project_ids': [self.project1]})['reports'], [])

    def test_a_removed_report_is_listed_with_its_hash_and_has_no_file(self):
        from services import audit_evidence_pack as ep
        kept = self.report('SR-2026-1', '2026-04-10', env=self.env1, data=b'%PDF kept')
        self.report('SR-2026-2', '2026-04-11', env=self.env1, data=b'%PDF gone', pruned='2026-09-01')
        built = ep.build_zip(self.collect({'environment_ids': [self.env1]}))
        files = zip_files(built)
        self.assertIn('reports/SR-2026-1.pdf', files)
        self.assertNotIn('reports/SR-2026-2.pdf', files)
        listed = {r['report_no']: r for r in json.loads(files['manifest.json'])['reports']}
        self.assertEqual(sorted(listed), ['SR-2026-1', 'SR-2026-2'])
        import hashlib
        gone = listed['SR-2026-2']
        self.assertTrue(gone['removed'])
        self.assertIsNone(gone['file'])
        self.assertEqual(gone['sha256'], hashlib.sha256(b'%PDF gone').hexdigest())
        self.assertEqual(gone['removed_at'][:10], '2026-09-01')
        self.assertFalse(listed['SR-2026-1']['removed'])
        self.assertTrue(listed['SR-2026-1']['matches_record'])
        self.assertIsNotNone(kept)


class PersonalDataTest(PackBase):

    def test_no_e_mail_address_ip_address_or_identity_number_in_any_file(self):
        from services import audit_evidence_pack as ep
        e1 = self.finding(self.env1)
        self.audit('status_change', '2026-04-10', target_id=e1, name='erin@corp.example', email='erin@corp.example',
                   ip='198.51.100.7',
                   detail='Set false_p to True for finding. Reason: asked by dana@corp.example from 10.1.2.3 '
                          'and 2001:db8:85a3:0:0:8a2e:370:7334, TCKN 12345678901')
        self.false_positive([e1], name='fp for frank@corp.example',
                            justification='see ticket from gina@corp.example, host 192.168.0.14')
        self.risk_acceptance([e1], name='ra 10.0.0.1')
        self.report('SR-2026-1', '2026-04-10', env=self.env1)
        built = ep.build_zip(self.collect({'environment_ids': [self.env1]}), prepared_for='Acme (audit@acme.example)')
        checked = 0
        for name, blob in zip_files(built).items():
            if name.endswith('.pdf'):
                continue
            checked += 1
            text = blob.decode('utf-8')
            self.assertIsNone(EMAIL.search(text), (name, EMAIL.search(text)))
            self.assertIsNone(IPV4.search(text), (name, IPV4.search(text)))
            for marker in ('198.51.100.7', '2001:db8', '12345678901', 'corp.example'):
                self.assertNotIn(marker, text, name)
        self.assertEqual(checked, 6)
        files = zip_files(built)
        audit = table(files['audit_log.csv'])
        self.assertIn('[e-mail removed]', audit[1][7])
        self.assertIn('[address removed]', audit[1][7])
        self.assertIn('[number removed]', audit[1][7])
        self.assertEqual(audit[1][2], '[e-mail removed]')
        self.assertEqual(json.loads(files['manifest.json'])['prepared_for'], 'Acme ([e-mail removed])')

    def test_a_cell_that_could_be_read_as_a_formula_is_stored_as_text(self):
        from services import audit_evidence_pack as ep
        e1 = self.finding(self.env1)
        self.false_positive([e1], name='=HYPERLINK("x")', justification='@SUM(A1)')
        rows = table(ep.build_zip(self.collect({'environment_ids': [self.env1]})).files['false_positives.csv'])
        self.assertEqual(rows[1][0], '\'=HYPERLINK("x")')
        self.assertEqual(rows[1][1], "'@SUM(A1)")

    def test_scrub_leaves_ordinary_text_alone(self):
        from services import audit_evidence_pack as ep
        for text in ('Set false_p to True for finding #12', 'scanner 26.1.0.0059 at 12:30:45', 'CVE-2024-12345',
                     '2026-04-10T12:30:45', 'build 1234567890', None):
            self.assertEqual(ep.scrub(text), text)
        self.assertEqual(ep.scrub('mail a@b.example and 8.8.8.8'), 'mail [e-mail removed] and [address removed]')


class LimitTest(PackBase):

    def hint(self, error):
        self.assertIn('Narrow the period or the scope', str(error))
        self.assertTrue(error.user_message())

    def test_too_many_reports(self):
        from services import audit_evidence_pack as ep
        for n in range(3):
            self.report(f'SR-2026-{n}', '2026-04-10', env=self.env1)
        with patch.object(ep, 'EVIDENCE_PACK_MAX_REPORTS', 2):
            with self.assertRaises(ep.PackTooLarge) as caught:
                self.collect({'environment_ids': [self.env1]})
        self.assertEqual(caught.exception.reason, 'reports')
        self.hint(caught.exception)

    def test_the_reports_alone_over_the_size_limit(self):
        from services import audit_evidence_pack as ep
        self.report('SR-2026-1', '2026-04-10', env=self.env1, data=b'x' * 600)
        self.report('SR-2026-2', '2026-04-11', env=self.env1, data=b'y' * 600)
        with patch.object(ep, 'EVIDENCE_PACK_MAX_BYTES', 1000):
            with self.assertRaises(ep.PackTooLarge) as caught:
                self.collect({'environment_ids': [self.env1]})
        self.assertEqual(caught.exception.reason, 'bytes')
        self.hint(caught.exception)

    def test_the_zip_over_the_size_limit(self):
        from services import audit_evidence_pack as ep
        self.report('SR-2026-1', '2026-04-10', env=self.env1, data=os.urandom(6000))
        pack = self.collect({'environment_ids': [self.env1]})
        with patch.object(ep, 'EVIDENCE_PACK_MAX_BYTES', 3000):
            with self.assertRaises(ep.PackTooLarge) as caught:
                ep.build_zip(pack)
        self.assertEqual(caught.exception.reason, 'bytes')
        self.hint(caught.exception)

    def test_the_audit_log_over_its_row_limit(self):
        from services import audit_evidence_pack as ep
        finding = self.finding(self.env1)
        for day in ('2026-04-10', '2026-04-11', '2026-04-12'):
            self.audit('status_change', day, target_id=finding)
        with patch.object(ep, 'EVIDENCE_PACK_MAX_AUDIT_ROWS', 2):
            with self.assertRaises(ep.PackTooLarge) as caught:
                self.collect({'environment_ids': [self.env1]})
        self.assertEqual(caught.exception.reason, 'audit_rows')
        self.hint(caught.exception)
        with patch.object(ep, 'EVIDENCE_PACK_MAX_AUDIT_ROWS', 3):
            self.assertEqual(len(self.collect({'environment_ids': [self.env1]})['audit']), 3)

    def test_a_table_over_the_csv_limit(self):
        from services import audit_evidence_pack as ep
        finding = self.finding(self.env1)
        for n in range(3):
            self.false_positive([finding], name=f'fp-{n}')
        with patch.object(ep, 'EVIDENCE_PACK_MAX_CSV_ROWS', 2):
            with self.assertRaises(ep.PackTooLarge) as caught:
                self.collect({'environment_ids': [self.env1]})
        self.assertEqual(caught.exception.reason, 'csv_rows')
        self.hint(caught.exception)

    def test_a_too_large_pack_is_a_permanent_report_error(self):
        from services import audit_evidence_pack as ep
        from services.scan_report_service import ScanReportError
        self.assertTrue(issubclass(ep.PackTooLarge, ScanReportError))

    def test_the_period_and_the_scope_are_validated(self):
        from datetime import date
        from services import audit_evidence_pack as ep
        for period in ((date(2026, 5, 1), date(2026, 4, 1)), (date(2025, 1, 1), date(2026, 5, 31)), ('x', 'y'), None):
            with self.assertRaises(ep.PackScopeError, msg=period):
                self.collect({'project_ids': [self.project1]}, period)
        with self.assertRaises(ep.PackScopeError):
            self.collect({'project_ids': []})
        with self.assertRaises(ep.PackScopeError):
            self.collect({})
        with self.assertRaises(ep.PackScopeError):
            self.collect({'environment_ids': [self.env3], 'project_ids': [self.project1]})   # they narrow: nothing left
        # 400 days is allowed, 401 is not
        self.assertEqual(self.collect({'project_ids': [self.project1]},
                                      (date(2025, 4, 27), date(2026, 5, 31)))['period']['days'], 400)
        with self.assertRaises(ep.PackScopeError):
            self.collect({'project_ids': [self.project1]}, (date(2025, 4, 26), date(2026, 5, 31)))


class ManifestTest(PackBase):

    def test_the_manifest_hashes_are_the_files_hashes(self):
        import hashlib
        from services import audit_evidence_pack as ep
        e1 = self.finding(self.env1)
        self.scan(self.env1, TRIVY, '2026-04-10')
        self.false_positive([e1])
        self.risk_acceptance([e1])
        self.audit('status_change', '2026-04-10', target_id=e1)
        self.report('SR-2026-1', '2026-04-10', env=self.env1)
        built = ep.build_zip(self.collect({'project_ids': [self.project1]}), prepared_for='Acme Audit Team',
                             pack_no='EP-2026-1', extra_files={'control_mapping.pdf': b'%PDF mapping'},
                             generated_at=at('2026-10-23', 9))
        files = zip_files(built)
        self.assertEqual(sorted(files), ['audit_log.csv', 'control_mapping.pdf', 'coverage.csv', 'false_positives.csv',
                                         'manifest.json', 'reports/SR-2026-1.pdf', 'risk_acceptances.csv',
                                         'sla.csv'])
        manifest = json.loads(files['manifest.json'])
        listed = {f['name']: f for f in manifest['files']}
        self.assertEqual(sorted(listed), sorted(set(files) - {'manifest.json'}))
        for name, entry in listed.items():
            self.assertEqual(entry['sha256'], hashlib.sha256(files[name]).hexdigest(), name)
            self.assertEqual(entry['size'], len(files[name]), name)
        self.assertEqual(manifest['prepared_for'], 'Acme Audit Team')
        self.assertEqual(manifest['pack_no'], 'EP-2026-1')
        self.assertEqual(manifest['generated_at'], '2026-10-23T09:00:00Z')
        self.assertEqual(manifest['mapping_version'], '2026-11')
        self.assertEqual(manifest['period'], {'from': '2026-03-01', 'to': '2026-05-31', 'days': 92})
        self.assertEqual(manifest['row_counts']['audit_log.csv'], 1)
        self.assertEqual([r['report_no'] for r in manifest['reports']], ['SR-2026-1'])
        self.assertEqual(manifest['reports'][0]['file'], 'reports/SR-2026-1.pdf')
        self.assertEqual(manifest['audit']['out_of_scope_actions'], ['bulk_risk_acceptance', 'create_ra_bundle'])
        self.assertEqual(manifest['personal_data']['included'], ['name', 'role'])
        self.assertEqual(built.manifest_json, files['manifest.json'])
        self.assertEqual(built.sha256, hashlib.sha256(built.data).hexdigest())

    def test_the_same_content_is_the_same_zip(self):
        from services import audit_evidence_pack as ep
        self.report('SR-2026-1', '2026-04-10', env=self.env1)
        pack = self.collect({'environment_ids': [self.env1]})
        stamp = at('2026-10-23', 9)
        self.assertEqual(ep.build_zip(pack, generated_at=stamp).data, ep.build_zip(pack, generated_at=stamp).data)

    def test_the_sealed_manifest_hook_gets_the_manifests_bytes_and_is_written_last(self):
        import hashlib
        from services import audit_evidence_pack as ep
        seen = {}

        def seal(manifest_data, manifest_bytes):
            seen['bytes'] = manifest_bytes
            seen['pack_no'] = manifest_data['pack_no']
            return b'%PDF sealed ' + hashlib.sha256(manifest_bytes).hexdigest().encode()

        built = ep.build_zip(self.collect({'environment_ids': [self.env1]}), pack_no='EP-1', manifest_pdf=seal)
        files = zip_files(built)
        self.assertEqual(seen['bytes'], files['manifest.json'])
        self.assertEqual(seen['pack_no'], 'EP-1')
        self.assertTrue(files['manifest.pdf'].endswith(hashlib.sha256(files['manifest.json']).hexdigest().encode()))
        self.assertNotIn('manifest.pdf', {f['name'] for f in json.loads(files['manifest.json'])['files']})

    def test_the_csv_dialect(self):
        from services import audit_evidence_pack as ep
        built = ep.build_zip(self.collect({'environment_ids': [self.env1]}))
        for name in ('coverage.csv', 'sla.csv', 'risk_acceptances.csv', 'false_positives.csv', 'audit_log.csv'):
            blob = built.files[name]
            self.assertTrue(blob.startswith(b'\xef\xbb\xbf'), name)
            self.assertIn(b'\r\n', blob, name)
            self.assertNotIn(b'\n', blob.replace(b'\r\n', b''), name)

    def test_an_empty_period_still_makes_every_file(self):
        from services import audit_evidence_pack as ep
        files = zip_files(ep.build_zip(self.collect({'project_ids': [self.project1]})))
        self.assertEqual(sorted(files), ['audit_log.csv', 'coverage.csv', 'false_positives.csv', 'manifest.json',
                                         'risk_acceptances.csv', 'sla.csv'])
        self.assertEqual(len(table(files['audit_log.csv'])), 1)
        self.assertEqual(len(table(files['sla.csv'])), 6)
