"""AUD-01 part 5: the audit evidence pack in the scan report queue (internal plan AUD-01 4.1).

PostgreSQL (`pg_support`), the real app, the real queue (`scan_report_jobs.process_report`), the real collector and zip
builder of part 4, ReportLab for the two PDFs of the pack; the signing key is generated per run
(`tests/rpt_03_support.py`). What is checked:

- a request writes a `queued` row (`kind='evidence_pack'`, `format='zip'`, the scope the request resolved to and the
  period frozen in `scope_json`) and its `audit_evidence_pack_requested` row in one transaction; `zip` is no format a
  request form may ask for, and only a pack's data can be rendered as one;
- the queue makes it: the nine files, the zip's SHA-256 in `pdf_sha256` (what the verification page compares), the
  manifest.json hash as the data snapshot, the manifest naming the requester by name and role and the pack by its
  number, the control mapping from `compliance_mapping.EVIDENCE`, `audit_evidence_pack_generated` by the system actor;
- the seal: without a key the manifest is drawn and not sealed; with one, `manifest.pdf` is sealed (RPT-03, B-B without
  a time stamp server, B-T with one), the zip and `control_mapping.pdf` are not, and a key that cannot sign fails the
  pack for good;
- claim, lease and attempts as for any report: one worker claims it, the lease is extended before the build, a worker
  whose lease was taken over writes nothing, three attempts end `failed` with `audit_evidence_pack_failed`, and an
  expired lease on the last attempt ends it the same way;
- a limit (`PackTooLarge`: bytes, reports) is a permanent failure at the first attempt, with the narrowing hint.

Run on the VM only.
"""
import gzip
import hashlib
import io
import json
import os
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import rpt_03_support as support  # noqa: E402
from tests.aud_pack_support import PERIOD, PackBase, at  # noqa: E402

T0 = datetime(2026, 6, 10, 9, 0)
EXPECTED_FILES = {'reports/SR-2026-900001.pdf', 'coverage.csv', 'sla.csv', 'risk_acceptances.csv',
                  'false_positives.csv', 'audit_log.csv', 'control_mapping.pdf', 'manifest.json', 'manifest.pdf'}


def clock(moment=T0):
    return lambda: moment


def utcnow():
    """Naive UTC now: a test key is valid from yesterday, so a sealed pack is made at the real time."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class PackJobBase(PackBase):

    def setUp(self):
        super().setUp()
        self.mail = patch('services.email_service.send_scan_report_ready', return_value=True)
        self.mail_mock = self.mail.start()
        self.addCleanup(self.mail.stop)
        self.drop_key()
        self.addCleanup(self.drop_key)
        self.report('SR-2026-900001', '2026-04-10', env=self.env1, project=self.project1)
        self.scan(self.env1, 'Trivy Scan', '2026-04-11')

    def drop_key(self):
        """No signing key and no time stamp address: a test installs what it needs. Runs as a cleanup, after the
        test's own app context is gone, so it opens one."""
        from sqlalchemy import text
        for name in ('SCAN_REPORT_SIGNING_PKCS12', 'SCAN_REPORT_SIGNING_PASSWORD'):
            os.environ.pop(name, None)
        with self.app.app_context():
            with self.db.engine.begin() as conn:
                conn.execute(text("DELETE FROM system_setting WHERE key LIKE 'SCAN_REPORT_SIGNING%' "
                                  "OR key = 'SCAN_REPORT_TSA_URL'"))

    def install_key(self):
        from services import scan_report_signing as signing
        from utils.audit import human_actor
        data, cert = support.make_signing_pkcs12()
        signing.install_signing_key(data, support.PASSWORD, actor=human_actor(self.requester()))
        return cert

    def requester(self):
        from models.dashboard import User
        return self.db.session.get(User, 'pack_bob')

    def request(self, scope=None, language='en', period=PERIOD):
        from services import scan_report_service as svc
        from services.audit_evidence_pack import PackScope
        scope = {'project_ids': [self.project1, self.project2]} if scope is None else scope
        return svc.enqueue(PackScope(scope=scope, period=period, language=language, prepared_for='Auditor Ltd'),
                           None, self.requester())

    def process(self, report_id, moment=T0, owner='worker-a'):
        from models.native import NativeScanReport
        from services import scan_report_jobs as jobs
        result = jobs.process_report(report_id, owner, clock=clock(moment))
        self.db.session.expire_all()
        return result, self.db.session.get(NativeScanReport, report_id)

    def audits(self, action):
        from models.dashboard import AuditLog
        return list(self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id))

    @staticmethod
    def entries(row):
        with zipfile.ZipFile(io.BytesIO(bytes(row.pdf_data))) as archive:
            return {name: archive.read(name) for name in archive.namelist()}


class RequestTestCase(PackJobBase):

    def test_a_request_writes_a_queued_zip_row_with_its_frozen_scope_and_audit_row(self):
        report = self.request()
        self.assertEqual((report.kind, report.format, report.status, report.revision),
                         ('evidence_pack', 'zip', 'queued', 1))
        self.assertTrue(report.report_no.startswith('SR-'))
        self.assertEqual((report.environment_id, report.project_id, report.requested_by_id), (None, None, 'pack_bob'))
        self.assertEqual(report.scope_json, {
            'project_ids': [self.project1, self.project2], 'environment_ids': [self.env1, self.env2, self.env3],
            'period_from': '2026-03-01', 'period_to': '2026-05-31'})
        (entry,) = self.audits('audit_evidence_pack_requested')
        self.assertEqual((entry.actor_type, entry.user_id, entry.target_type, entry.target_id),
                         ('human', 'pack_bob', 'scan_report', str(report.id)))
        self.assertIn(report.report_no, entry.detail)
        self.assertIn('2026-03-01 to 2026-05-31', entry.detail)
        self.assertEqual(self.audits('scan_report_requested'), [])

    def test_a_portfolio_request_is_frozen_to_the_projects_it_resolved_to(self):
        report = self.request({'product_type_id': self.portfolio})
        self.assertEqual(report.product_type_id, self.portfolio)
        self.assertEqual(report.scope_json['project_ids'], [self.project1, self.project2])

    def test_zip_is_not_a_format_a_request_may_ask_for_and_only_a_pack_renders_as_one(self):
        from services import scan_report_service as svc
        self.assertNotIn('zip', svc.AVAILABLE_FORMATS)
        with self.assertRaises(svc.ScanReportError):
            svc.normalize_format('zip')
        with self.assertRaises(svc.ScanReportError):
            svc.render({'findings': []}, 'en', 'zip')

    def test_a_pack_cannot_be_scheduled_and_needs_a_user(self):
        from services import scan_report_service as svc
        from services.audit_evidence_pack import PackScope
        scope = PackScope(scope={'project_ids': [self.project1]}, period=PERIOD)
        with self.assertRaises(svc.ScanReportError):
            svc.enqueue(scope, None, None)
        with self.assertRaises(svc.ScanReportError):
            svc.enqueue(scope, None, self.requester(), schedule=object())
        self.assertEqual(self.audits('audit_evidence_pack_requested'), [])


class MakeTestCase(PackJobBase):

    def test_the_queue_makes_the_zip_with_its_nine_files_and_the_hashes_the_page_checks(self):
        from services import scan_report_service as svc
        report = self.request()
        result, row = self.process(report.id)
        self.assertEqual(result, 'ready')
        self.assertEqual((row.status, row.kind, row.format, row.attempts), ('ready', 'evidence_pack', 'zip', 1))
        archive = bytes(row.pdf_data)
        self.assertEqual(row.pdf_sha256, hashlib.sha256(archive).hexdigest())
        self.assertEqual((row.size_bytes, row.lease_owner, row.lease_expires_at), (len(archive), None, None))
        self.assertEqual(row.generated_at, T0)
        self.assertEqual(svc.verify(row.report_no, row.pdf_sha256)['result'], svc.VERIFY_MATCH)
        self.assertEqual(svc.verify(row.report_no, '0' * 64)['result'], svc.VERIFY_MISMATCH)

        files = self.entries(row)
        self.assertEqual(set(files), EXPECTED_FILES)
        manifest = json.loads(files['manifest.json'])
        self.assertEqual(manifest['pack_no'], row.report_no)
        self.assertEqual(manifest['requested_by'], {'name': 'Bob Approver', 'role': 'sec_admin'})
        self.assertEqual(manifest['prepared_for'], 'Auditor Ltd')
        listed = {f['name']: f for f in manifest['files']}
        self.assertEqual(set(listed), EXPECTED_FILES - {'manifest.json', 'manifest.pdf'})
        for name, entry in listed.items():
            self.assertEqual(entry['sha256'], hashlib.sha256(files[name]).hexdigest(), name)
        self.assertNotIn('bob@corp.example', files['manifest.json'].decode())
        # The data snapshot of a pack is its manifest.json (plan 7), and its hash the snapshot hash.
        self.assertEqual(row.snapshot_sha256, hashlib.sha256(files['manifest.json']).hexdigest())
        self.assertEqual(gzip.decompress(bytes(row.snapshot_data)), files['manifest.json'])
        self.assertIsNone(row.snapshot_schema)
        self.assertIsNone(row.counts)

        (entry,) = self.audits('audit_evidence_pack_generated')
        self.assertEqual((entry.actor_type, entry.user_name, entry.target_type, entry.target_id),
                         ('system', 'scan_report_jobs', 'scan_report', str(row.id)))
        self.assertIn(f'sha256 {row.pdf_sha256}', entry.detail)
        self.assertIn('manifest.pdf, not sealed', entry.detail)
        self.assertEqual(self.audits('scan_report_generated'), [])
        self.mail_mock.assert_called_once()

    def test_without_a_key_the_manifest_is_drawn_and_says_it_is_not_sealed(self):
        report = self.request()
        _result, row = self.process(report.id)
        self.assertIsNone(row.signature_info)
        files = self.entries(row)
        text = ' '.join(support.pdf_text(files['manifest.pdf']).split())
        self.assertIn('Audit evidence pack manifest', text)
        self.assertIn(row.report_no, text)
        self.assertIn('Bob Approver, sec_admin', text)
        self.assertIn('not sealed', text)
        self.assertIsNone(support.seal_widget(files['manifest.pdf']))
        # The manifest.pdf carries the hash of manifest.json, which in turn lists every other file.
        self.assertIn(hashlib.sha256(files['manifest.json']).hexdigest(), ''.join(text.split()))

    def test_the_control_mapping_comes_from_the_evidence_list_and_claims_no_compliance(self):
        from services import compliance_mapping
        report = self.request()
        _result, row = self.process(report.id)
        text = ' '.join(support.pdf_text(self.entries(row)['control_mapping.pdf']).split())
        for _scheme, code in compliance_mapping.EVIDENCE:
            self.assertIn(code, text)
        self.assertIn('not a statement that a requirement or a control is met', text)

    def test_a_turkish_pack_is_drawn_in_turkish(self):
        report = self.request(language='tr')
        _result, row = self.process(report.id)
        files = self.entries(row)
        text = ' '.join(support.pdf_text(files['manifest.pdf']).split())
        self.assertIn('Denetim kanıt paketi manifestosu', text)
        self.assertIn('Kişisel veriler', text)
        self.assertIn('Denetim kanıt paketinin kontrol eşlemesi',
                      ' '.join(support.pdf_text(files['control_mapping.pdf']).split()))


class SealTestCase(PackJobBase):

    def test_with_a_key_the_manifest_is_sealed_b_b_and_the_zip_and_mapping_are_not(self):
        from pyhanko.pdf_utils.reader import PdfFileReader
        cert = self.install_key()
        report = self.request()
        result, row = self.process(report.id, moment=utcnow())
        self.assertEqual(result, 'ready')
        files = self.entries(row)
        sealed = files['manifest.pdf']
        _signature, status = support.validate(sealed, cert)
        self.assertTrue(status.intact and status.valid and status.trusted)
        info = row.signature_info
        self.assertEqual((info['level'], info['tsa'], info['file']), ('B-B', 'none', 'manifest.pdf'))
        self.assertEqual(info['fingerprint_sha256'], hashlib.sha256(support.der(cert)).hexdigest())
        self.assertEqual(list(PdfFileReader(io.BytesIO(files['control_mapping.pdf'])).embedded_signatures), [])
        # What is hashed is the zip as stored, not a sealed file inside it.
        self.assertEqual(row.pdf_sha256, hashlib.sha256(bytes(row.pdf_data)).hexdigest())
        text = ' '.join(support.pdf_text(sealed).split())
        self.assertIn('electronically sealed', text)
        self.assertIn('not a qualified electronic seal', text)
        self.assertIn(row.report_no, text)       # the visible seal box prints the number too
        (entry,) = self.audits('audit_evidence_pack_generated')
        self.assertIn(f", manifest.pdf, sealed {info['fingerprint_sha256'][:16]}", entry.detail)

    def test_a_time_stamp_server_that_answers_makes_the_manifest_b_t(self):
        cert = self.install_key()
        with support.TsaServer('ok') as server, \
                patch('services.scan_report_signing.tsa_address_allowed', return_value=True):
            self.app.config['SETTINGS_SERVICE'].set('SCAN_REPORT_TSA_URL', server.url)
            result, row = self.process(self.request().id, moment=utcnow())
        self.assertEqual(result, 'ready')
        self.assertEqual((row.signature_info['level'], row.signature_info['tsa']), ('B-T', 'ok'))
        self.assertEqual(len(server.requests), 1)
        _signature, status = support.validate(self.entries(row)['manifest.pdf'], cert)
        self.assertIsNotNone(status.timestamp_validity)
        self.assertIn(', timestamped', self.audits('audit_evidence_pack_generated')[-1].detail)

    def test_nothing_reads_the_database_while_the_manifest_is_sealed(self):
        from services import scan_report_signing as signing
        self.install_key()
        open_during_seal = []

        def sealing(pdf, **kwargs):
            open_during_seal.append(self.db.session().in_transaction())
            return pdf, {'level': 'B-B', 'tsa': 'none', 'tsa_host': None, 'fingerprint_sha256': '0' * 64}
        with patch.object(signing, '_sign_with_tsa', side_effect=sealing):
            result, _row = self.process(self.request().id, moment=utcnow())
        self.assertEqual(result, 'ready')
        self.assertEqual(open_during_seal, [False])

    def test_a_key_that_cannot_sign_fails_the_pack_for_good_with_its_reason(self):
        from services import scan_report_signing as signing
        from utils.audit import human_actor
        data, _cert = support.make_signing_pkcs12(not_after=datetime.now(timezone.utc) + timedelta(days=2))
        signing.install_signing_key(data, support.PASSWORD, actor=human_actor(self.requester()))
        result, row = self.process(self.request().id, moment=utcnow() + timedelta(days=5))     # the key has expired
        self.assertEqual((result, row.status, row.attempts), ('failed', 'failed', 1))
        self.assertEqual(row.error_i18n['msgid'], signing.REFUSAL_MSGIDS['expired'])
        self.assertIsNone(row.pdf_data)
        (entry,) = self.audits('audit_evidence_pack_failed')
        self.assertEqual(entry.actor_type, 'system')
        self.assertIn('could not be sealed', entry.detail)
        self.assertEqual(self.audits('scan_report_failed'), [])


class QueueTestCase(PackJobBase):

    def test_one_worker_claims_it_and_another_gets_nothing_while_the_lease_holds(self):
        from services import scan_report_jobs as jobs
        report_id = self.request().id
        self.assertTrue(jobs.claim_report(self.db.session, report_id, 'worker-a', now=T0))
        self.assertFalse(jobs.claim_report(self.db.session, report_id, 'worker-b', now=T0 + timedelta(seconds=5)))
        self.assertEqual(self.process(report_id, T0 + timedelta(seconds=5), owner='worker-b')[0], 'not_claimed')
        self.assertEqual(self.audits('audit_evidence_pack_generated'), [])

    def test_the_lease_is_extended_before_the_build_and_a_taken_over_lease_builds_nothing(self):
        from services import scan_report_jobs as jobs
        calls = []
        real = jobs.extend_lease

        def spy(session, report_id, owner, now=None, **kw):
            calls.append(owner)
            return real(session, report_id, owner, now=now, **kw)
        report_id = self.request().id
        with patch.object(jobs, 'extend_lease', side_effect=spy):
            self.assertEqual(self.process(report_id)[0], 'ready')
        self.assertEqual(calls, ['worker-a'])

        second = self.request().id
        with patch.object(jobs, 'extend_lease', return_value=False), \
                patch('services.scan_report_service.render') as render:
            result, row = self.process(second)
        self.assertEqual(result, 'lost')
        render.assert_not_called()
        self.assertEqual((row.status, row.pdf_data), ('running', None))
        self.assertEqual(len(self.audits('audit_evidence_pack_generated')), 1)

    def test_a_worker_whose_lease_was_taken_over_while_it_built_writes_nothing(self):
        from sqlalchemy import text
        from services import scan_report_service as svc
        report_id = self.request().id
        real = svc.render

        def taken_over(data, language, fmt=None, **kw):
            built = real(data, language, fmt, **kw)
            with self.db.engine.begin() as conn:
                conn.execute(text("UPDATE n_scan_report SET lease_owner = 'worker-b' WHERE id = :i"), {'i': report_id})
            return built
        with patch.object(svc, 'render', side_effect=taken_over):
            result, row = self.process(report_id)
        self.assertEqual((result, row.status, row.lease_owner, row.pdf_data), ('lost', 'running', 'worker-b', None))
        self.assertEqual(self.audits('audit_evidence_pack_generated'), [])

    def test_three_attempts_then_failed_with_the_pack_audit_row_and_a_reference_not_the_exception(self):
        from services import audit_evidence_pack as pack
        report_id = self.request().id
        with patch.object(pack, 'collect_for_scope', side_effect=RuntimeError('secret internal detail 0xfeed')):
            first, row = self.process(report_id, T0)
            self.assertEqual((first, row.status, row.attempts), ('retry', 'queued', 1))
            self.assertEqual(self.process(report_id, T0 + timedelta(seconds=10))[0], 'not_claimed')   # retry delay
            second, row = self.process(report_id, T0 + timedelta(minutes=2))
            self.assertEqual((second, row.status, row.attempts), ('retry', 'queued', 2))
            third, row = self.process(report_id, T0 + timedelta(minutes=20))
        self.assertEqual((third, row.status, row.attempts), ('failed', 'failed', 3))
        self.assertNotIn('secret internal detail', row.error)
        self.assertIn('reference', row.error)
        (entry,) = self.audits('audit_evidence_pack_failed')
        self.assertEqual((entry.actor_type, entry.target_id), ('system', str(report_id)))
        self.assertNotIn('secret internal detail', entry.detail)
        self.assertEqual(self.audits('scan_report_failed'), [])
        self.assertIsNone(row.pdf_data)

    def test_an_expired_lease_on_the_last_attempt_ends_a_pack_with_its_own_audit_row(self):
        from services import scan_report_jobs as jobs
        from sqlalchemy import text
        report_id = self.request().id
        self.db.session.execute(text("UPDATE n_scan_report SET status = 'running', attempts = 3, "
                                     "lease_owner = 'dead-worker', lease_expires_at = :t WHERE id = :i"),
                                {'t': T0, 'i': report_id})
        self.db.session.commit()
        requeued, failed = jobs.requeue_stale(self.db.session, now=T0 + timedelta(minutes=1))
        self.assertEqual((requeued, failed), (0, [report_id]))
        (entry,) = self.audits('audit_evidence_pack_failed')
        self.assertIn('3 attempts', entry.detail)
        self.assertEqual(self.audits('scan_report_failed'), [])


class LimitTestCase(PackJobBase):

    def assert_permanent(self, report_id, reason_text):
        result, row = self.process(report_id)
        self.assertEqual((result, row.status, row.attempts), ('failed', 'failed', 1))
        self.assertIn('Narrow the period', row.error)
        self.assertIn(reason_text, row.error)
        self.assertTrue(row.error_i18n)
        self.assertIsNone(row.pdf_data)
        (entry,) = self.audits('audit_evidence_pack_failed')
        self.assertIn('Narrow the period', entry.detail)
        self.assertEqual(self.audits('audit_evidence_pack_generated'), [])

    def test_a_zip_over_the_size_limit_is_a_permanent_failure_with_the_hint(self):
        from services import audit_evidence_pack as pack
        report_id = self.request().id
        with patch.object(pack, 'EVIDENCE_PACK_MAX_BYTES', 2000):
            self.assert_permanent(report_id, 'larger than')

    def test_more_reports_than_the_limit_is_a_permanent_failure_with_the_hint(self):
        from services import audit_evidence_pack as pack
        self.report('SR-2026-900002', '2026-04-12', env=self.env1, project=self.project1)
        report_id = self.request().id
        with patch.object(pack, 'EVIDENCE_PACK_MAX_REPORTS', 1):
            self.assert_permanent(report_id, 'reports')

    def test_a_scope_that_no_longer_resolves_is_permanent_too(self):
        from sqlalchemy import text
        report_id = self.request().id
        self.db.session.execute(text("UPDATE n_scan_report SET scope_json = '{}' WHERE id = :i"), {'i': report_id})
        self.db.session.commit()
        result, row = self.process(report_id)
        self.assertEqual((result, row.status, row.attempts), ('failed', 'failed', 1))
        self.assertEqual(len(self.audits('audit_evidence_pack_failed')), 1)
