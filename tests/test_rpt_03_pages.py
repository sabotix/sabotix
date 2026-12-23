"""RPT-03 part 2: the seal in the queue, on the pages, in the settings and in Connected features.

PostgreSQL (`pg_support`), the real app, the real queue (`scan_report_jobs.process_report`), the real templates and
xhtml2pdf; the key is generated per run (`tests/rpt_03_support.py`). What is checked:

- the queue seals a PDF after the render and before the size check and the hash: `pdf_sha256` and `size_bytes` are the
  sealed file's, the verify page matches the sealed file and not the bytes before sealing, the size limit applies to
  the sealed file, the audit row says `sealed <fingerprint>`; the document control row names the certificate;
- K5 a: a key that cannot sign fails the report for good with its reason and no exception text; an unexpected seal
  error is retried with a reference; K6 a: a time stamp server that does not answer leaves a B-B seal;
- Word and CSV files and an installation without a key are never sealed; all four kinds are;
- the list, detail and verify pages show the seal (and only to someone who may open the report); an old unsealed
  report still verifies;
- the time stamp settings (http allowed, https with credentials, the address check) and the Connected features row.
"""
import base64
import datetime as dt
import hashlib
import io
import logging
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import rpt_03_support as support  # noqa: E402
from tests.test_rpt_01_scan_report_routes import _Base as _RoutesBase  # noqa: E402
from tests.test_rpt_01_scan_report_service import _Base as _ServiceBase  # noqa: E402


def _install(user, **kw):
    from services import scan_report_signing as signing
    from utils.audit import human_actor
    data, cert = support.make_signing_pkcs12(**kw)
    signing.install_signing_key(data, support.PASSWORD, actor=human_actor(user))
    return cert


class QueueTestCase(_ServiceBase):

    def setUp(self):
        super().setUp()
        for key in ('SCAN_REPORT_SIGNING_PKCS12', 'SCAN_REPORT_SIGNING_PASSWORD'):
            os.environ.pop(key, None)
        self.mail = patch('services.email_service.send_scan_report_ready', return_value=True)
        self.mail.start()
        self.addCleanup(self.mail.stop)

    def request(self, fmt=None, **opts):
        from services import scan_report_service as svc
        return svc.enqueue(self.scope(scan_tool=self.fortify, options=opts), None, self.user, fmt=fmt)

    def process(self, report, clock=None):
        from models.native import NativeScanReport
        from services import scan_report_jobs as jobs
        result = jobs.process_report(report.id, 'worker-a', clock=clock)
        self.db.session.expire_all()
        return result, self.db.session.get(NativeScanReport, report.id)

    def rendered(self):
        """Patch the render so the test sees the bytes before sealing."""
        from services import scan_report_service as svc
        seen = []
        original = svc.render

        def render(data, language, fmt=None):
            pdf = original(data, language, fmt)
            seen.append(pdf)
            return pdf
        return patch.object(svc, 'render', side_effect=render), seen

    def audit(self, action):
        from models.dashboard import AuditLog
        return [a for a in self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id)]

    def test_a_report_is_sealed_hashed_as_the_sealed_file_and_verifies(self):
        from services import scan_report_service as svc
        cert = _install(self.user)
        report = self.request()
        patcher, seen = self.rendered()
        with patcher:
            result, row = self.process(report)
        self.assertEqual(result, 'ready')
        sealed = bytes(row.pdf_data)
        unsealed = seen[0]
        self.assertTrue(sealed.startswith(unsealed) and len(sealed) > len(unsealed))
        self.assertEqual(row.pdf_sha256, hashlib.sha256(sealed).hexdigest())
        self.assertEqual(row.size_bytes, len(sealed))
        _signature, status = support.validate(sealed, cert)
        self.assertTrue(status.intact and status.valid and status.trusted)
        info = row.signature_info
        self.assertEqual((info['level'], info['tsa'], info['field_name']), ('B-B', 'none', 'ScanReportSeal'))
        self.assertEqual(info['fingerprint_sha256'], hashlib.sha256(support.der(cert)).hexdigest())
        self.assertEqual(svc.verify(row.report_no, row.pdf_sha256)['result'], svc.VERIFY_MATCH)
        self.assertEqual(svc.verify(row.report_no, hashlib.sha256(unsealed).hexdigest())['result'],
                         svc.VERIFY_MISMATCH)
        (entry,) = self.audit('scan_report_generated')
        self.assertIn(f", sealed {info['fingerprint_sha256'][:16]}", entry.detail)
        text = ' '.join(support.pdf_text(sealed).split())
        self.assertIn('Electronic seal', text)
        self.assertIn(info['fingerprint_sha256'][:16], text)
        # The seal is document control: the data hash is the same as without it.
        snapshot = svc.load_snapshot(row)
        self.assertEqual(snapshot['document']['seal']['fingerprint_sha256'], info['fingerprint_sha256'])
        self.assertEqual(svc.snapshot_hash(snapshot), row.snapshot_sha256)

    def test_without_a_key_and_for_word_and_csv_nothing_is_sealed(self):
        report = self.request()
        result, row = self.process(report)
        self.assertEqual((result, row.signature_info), ('ready', None))
        self.assertIn(', not sealed', self.audit('scan_report_generated')[-1].detail)
        _install(self.user)
        for fmt in ('docx', 'csv'):
            with self.subTest(fmt=fmt):
                result, row = self.process(self.request(fmt=fmt))
                self.assertEqual((result, row.format, row.signature_info), ('ready', fmt, None))
                self.assertNotIn('sealed', self.audit('scan_report_generated')[-1].detail)

    def test_the_size_limit_applies_to_the_sealed_file(self):
        from services import scan_report_jobs as jobs
        from services import scan_report_service as svc
        _install(self.user)
        original = svc.render

        def render(data, language, fmt=None):
            pdf = original(data, language, fmt)
            jobs.SCAN_REPORT_MAX_FILE_BYTES = len(pdf) + 10     # the unsealed file fits, the sealed one does not
            return pdf
        limit = jobs.SCAN_REPORT_MAX_FILE_BYTES
        self.addCleanup(setattr, jobs, 'SCAN_REPORT_MAX_FILE_BYTES', limit)
        with patch.object(svc, 'render', side_effect=render):
            result, row = self.process(self.request())
        self.assertEqual(result, 'failed')
        self.assertIsNone(row.pdf_data)
        self.assertTrue(row.error_i18n['msgid'].startswith('The PDF is %(size)s MB'))

    def test_an_expired_key_fails_the_report_for_good_with_its_reason(self):
        from services import scan_report_signing as signing
        _install(self.user, not_after=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2))
        later = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(days=5)
        result, row = self.process(self.request(), clock=lambda: later)
        self.assertEqual(result, 'failed')
        self.assertEqual((row.status, row.attempts), ('failed', 1))
        self.assertEqual(row.error_i18n['msgid'], signing.REFUSAL_MSGIDS['expired'])
        self.assertEqual(row.error, 'The report could not be sealed: the signing certificate has expired.')
        self.assertIsNone(row.pdf_data)
        (entry,) = self.audit('scan_report_failed')
        self.assertIn('could not be sealed', entry.detail)

    def test_an_unexpected_seal_error_is_retried_with_a_reference_and_no_text(self):
        from services import scan_report_signing as signing
        _install(self.user)
        with patch.object(signing, 'sign', side_effect=RuntimeError('pyhanko internal detail 0xdeadbeef')):
            result, row = self.process(self.request())
        self.assertEqual(result, 'retry')
        self.assertEqual(row.status, 'queued')
        self.assertTrue(row.error.startswith('The report could not be sealed (reference '))
        self.assertNotIn('deadbeef', row.error)

    def test_a_time_stamp_server_that_does_not_answer_leaves_a_b_b_seal(self):
        _install(self.user)
        self.app.config['SETTINGS_SERVICE'].set('SCAN_REPORT_TSA_URL', 'http://127.0.0.1:9/tsa')
        result, row = self.process(self.request())
        self.assertEqual(result, 'ready')
        self.assertEqual((row.signature_info['level'], row.signature_info['tsa'], row.signature_info['tsa_host']),
                         ('B-B', 'failed:refused', '127.0.0.1'))
        self.assertIn('time stamp failed:refused', self.audit('scan_report_generated')[-1].detail)
        # Review 3: the PDF itself must not claim a time stamp it does not carry.
        text = ' '.join(support.pdf_text(bytes(row.pdf_data)).split())
        self.assertIn('a time stamp was requested from 127.0.0.1 (see the signature panel)', text)
        self.assertNotIn('B-T', text)
        self.assertNotIn('time stamp server 127.0.0.1', text)

    def test_no_transaction_is_open_while_the_time_stamp_server_is_asked(self):
        """Review 2: the site name and the verify address are read before the render's rollback, not inside the seal
        (a cache miss there left the session idle in a transaction for the whole time stamp exchange)."""
        from sqlalchemy import text
        from services import scan_report_signing as signing
        from services.branding_service import BrandingService
        _install(self.user)
        open_during_seal = []

        real_branding = BrandingService.get_branding_context

        def branding():
            self.db.session.execute(text('SELECT 1'))      # what a cache miss does
            return real_branding()

        def sealing(pdf, **kwargs):
            open_during_seal.append(self.db.session().in_transaction())
            return pdf, {'level': 'B-B', 'tsa': 'none', 'tsa_host': None,
                         'fingerprint_sha256': '0' * 64}
        with patch.object(BrandingService, 'get_branding_context', side_effect=branding), \
                patch.object(signing, '_sign_with_tsa', side_effect=sealing):
            result, _row = self.process(self.request())
        self.assertEqual(result, 'ready')
        self.assertEqual(open_during_seal, [False])

    def test_a_time_stamp_server_that_answers_makes_it_b_t(self):
        cert = _install(self.user)
        with support.TsaServer('ok') as server, \
                patch('services.scan_report_signing.tsa_address_allowed', return_value=True):
            self.app.config['SETTINGS_SERVICE'].set('SCAN_REPORT_TSA_URL', server.url)
            result, row = self.process(self.request())
        self.assertEqual(result, 'ready')
        self.assertEqual((row.signature_info['level'], row.signature_info['tsa']), ('B-T', 'ok'))
        self.assertEqual(len(server.requests), 1)
        _signature, status = support.validate(bytes(row.pdf_data), cert)
        self.assertIsNotNone(status.timestamp_validity)
        self.assertIn(', timestamped', self.audit('scan_report_generated')[-1].detail)

    def scheduled(self, schedule_id):
        """A queued scheduled report of the schedule, with the sample world's data."""
        report = self.request()
        report.origin, report.schedule_id, report.requested_by_id = 'scheduled', schedule_id, None
        self.db.session.commit()
        return report

    def test_an_unchanged_scheduled_report_does_not_point_at_an_unsealed_pdf_while_signing_is_on(self):
        """Review 11: the schedule's last ready report was made before the key was installed; with the data
        unchanged, the next run used to answer `unchanged` and send recipients to that unsealed file for good. Now it
        renders and seals a new PDF, and only then is `unchanged` possible again (also after the key has expired:
        the sealed report was valid when it was sealed)."""
        from models.native import NativeScanReportSchedule
        schedule = NativeScanReportSchedule(
            environment_id=self.env.id, project_id=self.project.id, scan_tool_id=self.fortify.id, enabled=True,
            cadence='weekly', weekday=0, options={'run': 'current'}, next_run_at=dt.datetime(2026, 10, 12, 4, 45),
            created_by_id=self.user.id)
        self.db.session.add(schedule)
        self.db.session.commit()
        first = self.scheduled(schedule.id)
        result, row = self.process(first)
        self.assertEqual((result, row.signature_info), ('ready', None), 'signing was off')
        _install(self.user)
        second = self.scheduled(schedule.id)
        result, row = self.process(second)
        self.assertEqual(result, 'ready', 'the previous report is unsealed: this one is rendered and sealed')
        self.assertIsNotNone(row.signature_info)
        self.assertIsNotNone(row.pdf_data)
        third = self.scheduled(schedule.id)
        result, row = self.process(third)
        self.assertEqual(result, 'unchanged', 'the previous report is sealed and the data is the same')
        fourth = self.scheduled(schedule.id)
        after_expiry = lambda: dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(days=400)  # noqa: E731
        result, _row = self.process(fourth, clock=after_expiry)
        self.assertEqual(result, 'unchanged', 'an expired key does not undo a seal that was valid when it was made')

    def test_the_sweep_warns_once_when_the_certificate_expires_soon(self):
        from services import scan_report_jobs as jobs
        _install(self.user, not_after=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10))
        records = []

        class Catch(logging.Handler):
            def emit(self, record):
                records.append(record)
        handler = Catch(level=logging.WARNING)
        logging.getLogger('services.scan_report_jobs').addHandler(handler)
        try:
            jobs.run_sweep(self.db.session)
        finally:
            logging.getLogger('services.scan_report_jobs').removeHandler(handler)
        warnings = [r.getMessage() for r in records if 'signing certificate' in r.getMessage()]
        self.assertEqual(len(warnings), 1)
        self.assertNotIn(support.PASSWORD, warnings[0])


class DeltaQueueTestCase(unittest.TestCase):
    """The comparison report is sealed like the others (K7 a: every kind)."""

    def test_a_comparison_is_sealed(self):
        from tests.test_rpt_06_delta_routes import CapturingMail, DeltaQueueTest
        case = DeltaQueueTest('test_a_queued_comparison_goes_to_ready')
        case.setUp()
        try:
            delta_id = case.queued_delta()
            with case.app.app_context():
                from models import db
                from models.dashboard import User
                from models.native import NativeScanReport
                from services import scan_report_jobs
                cert = _install(db.session.get(User, 'rpt-admin'))
                with patch('services.email_service.get_mail_client', return_value=CapturingMail()):
                    outcome = scan_report_jobs.process_report(delta_id, scan_report_jobs.worker_identity(),
                                                              session=db.session)
                self.assertEqual(outcome, 'ready')
                row = db.session.get(NativeScanReport, delta_id, populate_existing=True)
                self.assertEqual((row.kind, row.signature_info['level']), ('delta', 'B-B'))
                _signature, status = support.validate(bytes(row.pdf_data), cert)
                self.assertTrue(status.intact and status.valid and status.trusted)
        finally:
            case.tearDown()


class PortfolioQueueTestCase(unittest.TestCase):
    """Project and portfolio reports are sealed too."""

    def test_project_and_portfolio_reports_are_sealed(self):
        from tests.test_rpt_08_portfolio_render import QueueTestCase as PortfolioQueue
        case = PortfolioQueue('test_a_portfolio_report_reaches_ready')
        case.setUp()
        try:
            cert = _install(case.user)
            for kw, kind in (({}, 'portfolio'), ({'root': case.beta, 'kind': 'project'}, 'project')):
                with self.subTest(kind=kind):
                    result, row, _mail = case.process(case.request(**kw))
                    self.assertEqual((result, row.kind, row.signature_info['level']), ('ready', kind, 'B-B'))
                    _signature, status = support.validate(bytes(row.pdf_data), cert)
                    self.assertTrue(status.intact and status.valid and status.trusted)
        finally:
            case.doCleanups()
            case.tearDown()


SEAL = {'level': 'B-T', 'field_name': 'ScanReportSeal', 'signed_at': '2026-10-07T12:00:00+00:00',
        'subject_cn': 'Kurum Mühür Ağrı', 'serial': '0A1B2C', 'fingerprint_sha256': 'f' * 64, 'tsa': 'ok',
        'tsa_host': 'tsa.example', 'md': 'sha256', 'certify': True}


class PagesTestCase(_RoutesBase):

    def sealed_report(self, seal=SEAL):
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReport
            report_id = self.report(db, self.p1, self.e1, 'rpt-owner', status='ready', pdf=b'%PDF-1.7 sealed')
            row = db.session.get(NativeScanReport, report_id)
            row.signature_info = dict(seal) if seal else None
            db.session.commit()
            return report_id, row.report_no

    def test_the_list_shows_the_sealed_chip(self):
        sealed, _no = self.sealed_report()
        plain, _no2 = self.sealed_report(seal=None)
        page = self.client_as('rpt-owner').get('/reports/scan/').get_data(as_text=True)
        self.assertEqual(page.count('data-scan-report-sealed'), 1)
        self.assertIn('Sealed', page)

    def test_the_detail_page_shows_the_seal(self):
        report_id, _no = self.sealed_report()
        page = self.client_as('rpt-owner').get(f'/reports/scan/{report_id}/').get_data(as_text=True)
        self.assertIn('data-scan-report-seal="B-T"', page)
        self.assertIn('Kurum Mühür Ağrı', page)
        self.assertIn('0A1B2C', page)
        self.assertIn('f' * 64, page)
        self.assertIn('From tsa.example', page)
        failed, _no = self.sealed_report(seal={**SEAL, 'level': 'B-B', 'tsa': 'failed:timeout'})
        page = self.client_as('rpt-owner').get(f'/reports/scan/{failed}/').get_data(as_text=True)
        self.assertIn('data-scan-report-tsa="failed:timeout"', page)
        self.assertIn('did not answer in time', page)

    def test_an_old_report_says_it_is_not_sealed_only_while_signing_is_on(self):
        report_id, _no = self.sealed_report(seal=None)
        page = self.client_as('rpt-owner').get(f'/reports/scan/{report_id}/').get_data(as_text=True)
        self.assertNotIn('data-scan-report-seal', page)
        with self.app.app_context():
            from models import db
            from models.dashboard import User
            _install(db.session.get(User, 'rpt-admin'))
        page = self.client_as('rpt-owner').get(f'/reports/scan/{report_id}/').get_data(as_text=True)
        self.assertIn('data-scan-report-seal="none"', page)

    def test_the_detail_page_reads_in_turkish(self):
        report_id, _no = self.sealed_report()
        with self.app.app_context():
            from models import db
            from models.dashboard import User
            db.session.get(User, 'rpt-owner').locale = 'tr'
            db.session.commit()
        page = self.client_as('rpt-owner').get(f'/reports/scan/{report_id}/').get_data(as_text=True)
        self.assertIn('Mühürlü', page)
        self.assertIn('Elektronik mühür', page)

    def test_verify_names_the_seal_to_someone_who_may_open_the_report_only(self):
        report_id, report_no = self.sealed_report()
        sha = hashlib.sha256(b'%PDF-1.7 sealed').hexdigest()
        owner = self.client_as('rpt-owner').post('/reports/scan/verify',
                                                 data={'report_no': report_no, 'sha256': sha}).get_data(as_text=True)
        self.assertIn('data-status-band="scan-report-verify-match"', owner)
        self.assertIn('data-status-band="scan-report-verify-sealed"', owner)
        self.assertIn('Kurum Mühür Ağrı', owner)
        self.assertIn('data-scan-report-verify-seal-note', owner)
        stranger = self.client_as('rpt-stranger').post('/reports/scan/verify',
                                                       data={'report_no': report_no, 'sha256': sha})
        text = stranger.get_data(as_text=True)
        self.assertNotIn('scan-report-verify-sealed', text)
        self.assertNotIn('Kurum Mühür Ağrı', text)

    def test_an_old_unsealed_report_still_verifies(self):
        _report_id, report_no = self.sealed_report(seal=None)
        sha = hashlib.sha256(b'%PDF-1.7 sealed').hexdigest()
        page = self.client_as('rpt-owner').post('/reports/scan/verify',
                                                data={'report_no': report_no, 'sha256': sha}).get_data(as_text=True)
        self.assertIn('data-status-band="scan-report-verify-match"', page)
        self.assertNotIn('scan-report-verify-sealed', page)


class TsaSettingsTestCase(_RoutesBase):

    def save(self, **values):
        from services import setting_registry as registry
        with self.app.test_request_context():
            form = {key: value for key, value in values.items()}
            for key in ('SCAN_REPORT_TSA_URL', 'SCAN_REPORT_TSA_USERNAME'):
                form.setdefault(key, registry.current(registry.SETTINGS[key])[0] or '')
                form[f'original__{key}'] = registry.current(registry.SETTINGS[key])[0] or ''
            return registry.save(registry.SCAN_REPORTS_PAGE, form, 'admin')

    def stored(self, key):
        from services import setting_registry as registry
        with self.app.app_context():
            return registry.current(registry.SETTINGS[key])[0]

    def test_http_and_https_are_accepted_and_credentials_need_https(self):
        resolver = patch('socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 80))])
        with resolver:
            self.assertEqual(self.save(SCAN_REPORT_TSA_URL='http://tsa.example/tsr').errors, {})
            self.assertEqual(self.stored('SCAN_REPORT_TSA_URL'), 'http://tsa.example/tsr')
            refused = self.save(SCAN_REPORT_TSA_USERNAME='kurum')
            self.assertIn('SCAN_REPORT_TSA_URL', refused.errors)
            self.assertIn('https', refused.errors['SCAN_REPORT_TSA_URL'])
            self.assertEqual(self.stored('SCAN_REPORT_TSA_USERNAME') or '', '')
            ok = self.save(SCAN_REPORT_TSA_URL='https://tsa.example/tsr', SCAN_REPORT_TSA_USERNAME='kurum',
                           SCAN_REPORT_TSA_PASSWORD='Tsa-Secret-Canary')
            self.assertEqual(ok.errors, {})
        with self.app.app_context():
            from models.dashboard import AuditLog
            from models import db
            details = ' '.join(a.detail or '' for a in db.session.query(AuditLog).filter_by(action='settings_update'))
            self.assertNotIn('Tsa-Secret-Canary', details)
            self.assertIn('SCAN_REPORT_TSA_PASSWORD', details)

    def test_a_loopback_or_metadata_address_is_refused(self):
        for address in ('http://127.0.0.1/tsr', 'http://169.254.169.254/latest', 'ftp://tsa.example/x',
                        'http://user:pw@tsa.example/'):
            with self.subTest(address=address):
                self.assertIn('SCAN_REPORT_TSA_URL', self.save(SCAN_REPORT_TSA_URL=address).errors)

    def test_the_default_address_check_still_refuses_http(self):
        from services.integrations import netcheck
        self.assertFalse(netcheck.check_admin_address('http://tsa.example/', resolve=False).ok)
        self.assertTrue(netcheck.check_admin_address('http://tsa.example/', resolve=False, allow_http=True).ok)
        self.assertFalse(netcheck.check_admin_address('http://127.0.0.1/', resolve=False, allow_http=True).ok)

    def test_the_connected_features_row(self):
        from services import outbound_registry
        with self.app.app_context():
            row = next(r for r in outbound_registry.evaluate(keys=('scan_report_tsa',)))
            self.assertEqual(row['state'], outbound_registry.NOT_CONFIGURED)
            self.app.config['SETTINGS_SERVICE'].set('SCAN_REPORT_TSA_URL', 'https://tsa.example:8443/tsr?x=1')
            row = next(r for r in outbound_registry.evaluate(keys=('scan_report_tsa',)))
            self.assertEqual(row['state'], outbound_registry.ON)
            self.assertEqual(str(row['destination']), 'https://tsa.example:8443')
        page = self.client_as('rpt-admin').get('/config/connected-features').get_data(as_text=True)
        self.assertIn('Time stamp server for sealed reports', page)


if __name__ == '__main__':
    unittest.main()
