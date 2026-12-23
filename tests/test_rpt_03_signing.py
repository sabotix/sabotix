"""RPT-03: sealing a scan report PDF (services/scan_report_signing.sign) on the real `render_pdf` output.

The key is generated per run (`tests/rpt_03_support.py`). What is checked: the sealed PDF validates with pyHanko
(intact, valid, trusted with the test certificate as the root), it is a certification signature that allows no change,
the visible box is the `ScanReportSeal` field on page 1 in `SEAL_BOX`, the box reads in the report's language with
Turkish letters, the original bytes stay a prefix (incremental update), the document control section prints the seal
row only while signing is on, and a Word or CSV row is never sealed. The data is RPT-01's sample world.
"""
import io
import os
import sys
import time
import tracemalloc
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import rpt_03_support as support  # noqa: E402
from tests.test_rpt_01_scan_report_service import _Base  # noqa: E402


class _SigningBase(_Base):

    def setUp(self):
        super().setUp()
        from services import scan_report_signing as signing
        self.signing = signing
        self.pkcs12, self.cert = support.make_signing_pkcs12()
        self.material = signing.load_signing_key(self.pkcs12, support.PASSWORD)

    def data(self, **opts):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(scan_tool=self.fortify, options=opts), None, self.user)
        data = svc.collect(svc.scope_for_report(report))
        return report, data

    def sealed(self, pdf, language='en', timestamper=None, tsa_host=None):
        return self.signing.sign(pdf, material=self.material, report_no='SR-2026-000001', language=language,
                                 site_name='Güvenlik Merkezi', verify_url='https://secops.example/reports/scan/verify',
                                 timestamper=timestamper, tsa_host=tsa_host)


class SealTestCase(_SigningBase):

    def test_a_rendered_report_is_sealed_and_validates(self):
        from pyhanko.sign.fields import MDPPerm
        from services import scan_report_service as svc
        _report, data = self.data()
        pdf = svc.render_pdf(data, 'en')
        signed, info = self.sealed(pdf)
        self.assertTrue(signed.startswith(pdf), 'an incremental update keeps the original bytes as a prefix')
        signature, status = support.validate(signed, self.cert)
        self.assertTrue(status.intact)
        self.assertTrue(status.valid)
        self.assertTrue(status.trusted)
        self.assertEqual(status.md_algorithm, 'sha256')
        self.assertEqual(signature.field_name, 'ScanReportSeal')
        self.assertEqual(signature.docmdp_level, MDPPerm.NO_CHANGES)
        self.assertIsNone(status.timestamp_validity)
        self.assertEqual(signature.sig_object['/SubFilter'], '/ETSI.CAdES.detached')
        self.assertEqual(info, {'level': 'B-B', 'field_name': 'ScanReportSeal', 'signed_at': info['signed_at'],
                                'subject_cn': 'SecOps Test Seal Ağrı', 'serial': self.material.summary.serial,
                                'fingerprint_sha256': self.material.summary.fingerprint_sha256, 'tsa': 'none',
                                'tsa_host': None, 'md': 'sha256', 'certify': True})
        self.assertNotIn(support.PASSWORD, repr(info))

    def test_the_visible_box_is_on_the_cover_bottom_right(self):
        from services import scan_report_service as svc
        _report, data = self.data()
        signed, _info = self.sealed(svc.render_pdf(data, 'en'))
        widget = support.seal_widget(signed, 0)
        self.assertIsNotNone(widget, 'no signature widget on page 1')
        rect = [round(float(v)) for v in widget['/Rect']]
        self.assertEqual(rect, list(self.signing.SEAL_BOX))
        self.assertIn('/AP', widget)
        for page in range(1, 3):
            self.assertIsNone(support.seal_widget(signed, page))

    def test_the_box_reads_in_the_report_language_with_turkish_letters(self):
        from flask_babel import force_locale
        for language, title, signer in (('tr', 'ELEKTRONİK MÜHÜR', 'İmzalayan'), ('en', 'ELECTRONIC SEAL', 'Signed by')):
            with self.subTest(language=language), force_locale(language):
                heading, lines = self.signing.seal_lines(site_name='Ağrı Güvenlik Şubesi', subject_cn='Kurum ğüşıöç',
                                                         signed_at=support._now(), report_no='SR-2026-000001',
                                                         verify_url='https://x.example/reports/scan/verify')
                self.assertEqual(heading, title)
                text = support.pdf_text(self.signing.draw_seal(heading, lines))
                self.assertIn(title, text)
                self.assertIn(signer, text)
                self.assertIn('ğüşıöç', text)
                self.assertIn('Ağrı Güvenlik Şubesi', text)
                self.assertIn('SR-2026-000001', text)

    def test_a_long_line_is_cut_to_the_box(self):
        from reportlab.pdfbase.pdfmetrics import stringWidth
        self.signing._register_fonts()
        cut = self.signing._fit('x' * 400, self.signing._FONT, 6.2, 225)
        self.assertTrue(cut.endswith('…'))
        self.assertLessEqual(stringWidth(cut, self.signing._FONT, 6.2), 225)

    def test_a_turkish_report_is_sealed_too(self):
        from services import scan_report_service as svc
        _report, data = self.data()
        signed, _info = self.sealed(svc.render_pdf(data, 'tr'), language='tr')
        _signature, status = support.validate(signed, self.cert)
        self.assertTrue(status.intact and status.valid and status.trusted)

    def test_an_ec_key_and_a_chain_seal_too(self):
        from services import scan_report_service as svc
        _report, data = self.data()
        pdf = svc.render_pdf(data, 'en')
        for pkcs12, root in ((support.make_signing_pkcs12(key='ec'), None), (support.make_signing_chain(), 'ca')):
            with self.subTest(key=pkcs12[1].subject.rfc4514_string()):
                self.material = self.signing.load_signing_key(pkcs12[0], support.PASSWORD)
                signed, _info = self.sealed(pdf)
                trust = pkcs12[2] if root == 'ca' else pkcs12[1]
                _signature, status = support.validate(signed, trust)
                self.assertTrue(status.intact and status.valid and status.trusted)

    def test_a_dummy_time_stamp_makes_it_b_t(self):
        timestamper, _tsa_cert = support.dummy_timestamper()
        signed, info = self.sealed(support.minimal_pdf(), timestamper=timestamper, tsa_host='tsa.example')
        self.assertEqual((info['level'], info['tsa'], info['tsa_host']), ('B-T', 'ok', 'tsa.example'))
        _signature, status = support.validate(signed, self.cert)
        self.assertTrue(status.intact and status.valid)
        self.assertIsNotNone(status.timestamp_validity)
        self.assertTrue(status.timestamp_validity.intact)

    def test_word_and_csv_rows_and_signing_off_return_the_bytes_untouched(self):
        class Row:
            report_no, language = 'SR-2026-000002', 'en'

            def __init__(self, fmt):
                self.format = fmt
        pdf = support.minimal_pdf()
        for fmt in ('docx', 'csv'):
            with self.subTest(fmt=fmt):
                self.assertEqual(self.signing.sign_if_configured(pdf, report=Row(fmt), material=self.material,
                                                                 site_name='S', verify_url='u'), (pdf, None))
        self.assertEqual(self.signing.sign_if_configured(pdf, report=Row('pdf'), material=None, site_name='S',
                                                         verify_url='u'), (pdf, None))
        signed, info = self.signing.sign_if_configured(pdf, report=Row('pdf'), material=self.material,
                                                       site_name='S', verify_url='u')
        self.assertNotEqual(signed, pdf)
        self.assertEqual(info['level'], 'B-B')


class DocumentControlTestCase(_SigningBase):

    def test_the_seal_row_is_printed_only_while_signing_is_on(self):
        from services import scan_report_service as svc
        _report, data = self.data()
        snapshot = svc.snapshot_hash(data)
        off = support.pdf_text(svc.render_pdf(data, 'en'))
        self.assertNotIn('Electronic seal', off)
        data['document']['seal'] = self.signing.document_seal(self.material)
        self.assertEqual(svc.snapshot_hash(data), snapshot, 'the seal is document control, not data')
        for language, row, note in (('en', 'Electronic seal', 'not a qualified electronic seal'),
                                    ('tr', 'Elektronik mühür', 'nitelikli elektronik mühür değildir')):
            with self.subTest(language=language):
                text = ' '.join(support.pdf_text(svc.render_pdf(data, language)).split())
                self.assertIn(row, text)
                self.assertIn(self.material.summary.fingerprint_sha256[:16], text)
                self.assertIn('PAdES', text)
                self.assertNotIn('B-B', text)
                self.assertNotIn('B-T', text)
                self.assertIn(note, text)

    def test_a_time_stamp_server_is_named_in_the_row(self):
        from services import scan_report_service as svc
        _report, data = self.data()
        data['document']['seal'] = self.signing.document_seal(self.material, tsa_host='tsa.example')
        text = ' '.join(support.pdf_text(svc.render_pdf(data, 'en')).split())
        self.assertIn('a time stamp was requested from tsa.example (see the signature panel)', text)
        self.assertNotIn('B-T', text, 'the document claims no level: the time stamp may still fail')
        self.assertNotIn('time stamp server tsa.example', text)


class TsaTestCase(unittest.TestCase):
    """Part 2 (K3 a, K6 a): the time stamp client against a loopback RFC 3161 server. A time stamp that cannot be had
    leaves a B-B seal and a `failed:<code>` result; no redirect is followed; credentials go over https only."""

    def setUp(self):
        from tests import pg_support
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.addCleanup(db.session.remove)
        from services import scan_report_signing as signing
        self.signing = signing
        self.pkcs12, self.cert = support.make_signing_pkcs12()
        self.material = signing.load_signing_key(self.pkcs12, support.PASSWORD)
        # The loopback server is an address the check refuses on purpose (review 7); these tests lift it, the ones
        # about the check itself stop this patch.
        from unittest.mock import patch
        self.address_patch = patch.object(signing, 'tsa_address_allowed', return_value=True)
        self.address_patch.start()
        self.addCleanup(self.address_patch.stop)

    def seal(self, timestamper):
        return self.signing._sign_with_tsa(support.minimal_pdf(), material=self.material, report_no='SR-T',
                                           language='en', site_name='S', verify_url='https://x/v', now=None,
                                           timestamper=timestamper, tsa_host=timestamper.host)

    def test_a_time_stamp_from_the_server_makes_it_b_t(self):
        with support.TsaServer('ok') as server:
            signed, info = self.seal(self.signing.timestamper_for(server.url))
        self.assertEqual((info['level'], info['tsa'], info['tsa_host']), ('B-T', 'ok', '127.0.0.1'))
        self.assertEqual(len(server.requests), 1, 'one time stamp request per seal (no size-estimating request)')
        self.assertEqual(server.requests[0][1].get('Content-Type'), 'application/timestamp-query')
        self.assertNotIn('Authorization', server.requests[0][1])
        _signature, status = support.validate(signed, self.cert)
        self.assertTrue(status.intact and status.valid and status.trusted)
        self.assertIsNotNone(status.timestamp_validity)

    def test_a_redirect_is_not_followed_and_the_seal_has_no_time_stamp(self):
        with support.TsaServer('redirect') as server:
            signed, info = self.seal(self.signing.timestamper_for(server.url))
        self.assertEqual([path for path, _h in server.requests], ['/tsa'])     # no second request
        self.assertEqual((info['level'], info['tsa']), ('B-B', 'failed:redirect'))
        _signature, status = support.validate(signed, self.cert)
        self.assertTrue(status.intact and status.valid)
        self.assertIsNone(status.timestamp_validity)

    def test_each_failure_has_its_code(self):
        for mode, code in (('unavailable', 'bad_response'), ('garbage', 'bad_response'), ('huge', 'too_large'),
                           ('slow', 'timeout')):
            with self.subTest(mode=mode), support.TsaServer(mode, sleep=3) as server:
                timestamper = self.signing.timestamper_for(server.url)
                timestamper.timeout = 1
                _signed, info = self.seal(timestamper)
                self.assertEqual(info['tsa'], f'failed:{code}')
                self.assertEqual(info['level'], 'B-B')
        closed = self.signing.timestamper_for('http://127.0.0.1:9/tsa')
        self.assertEqual(self.seal(closed)[1]['tsa'], 'failed:refused')
        self.assertIn('redirect', self.signing.tsa_reason_text('failed:redirect'))

    def test_credentials_never_go_over_http_and_go_as_basic_over_https(self):
        import logging
        with support.TsaServer('auth') as server:
            plain = self.signing.timestamper_for(server.url, username='user', password='pass')
            self.assertEqual(self.seal(plain)[1]['tsa'], 'failed:refused')
            self.assertEqual(server.requests, [])                               # nothing was sent
            records = []

            class Catch(logging.Handler):
                def emit(self, record):
                    records.append(record.getMessage())
            handler = Catch()
            logging.getLogger().addHandler(handler)
            try:
                secured = self.signing.timestamper_for(server.url, username='user', password='pass')
                secured.secure = True       # the loopback server is http; the client's https rule is what is lifted
                _signed, info = self.seal(secured)
                wrong = self.signing.timestamper_for(server.url, username='user', password='wrong-Pw-Canary')
                wrong.secure = True
                _signed, refused = self.seal(wrong)
            finally:
                logging.getLogger().removeHandler(handler)
        self.assertEqual(info['tsa'], 'ok')
        self.assertTrue(server.requests[0][1]['Authorization'].startswith('Basic '))
        self.assertEqual(refused['tsa'], 'failed:auth')
        import base64
        encoded = base64.b64encode(b'user:pass').decode('ascii')
        for line in records:
            self.assertNotIn(encoded, line)
            self.assertNotIn('wrong-Pw-Canary', line)
            self.assertNotIn('user:pass', line)
        self.assertEqual(repr(secured), '<TimeStamper 127.0.0.1>')

    def test_a_server_that_drips_its_answer_is_given_up_at_the_deadline(self):
        """Review 2: the per-operation timeout never trips on a server that sends a byte every 0.3 s; the whole
        request ends at `total_seconds` and the seal falls back to B-B with `failed:timeout`."""
        import time
        for mode in ('drip_headers', 'drip_body'):
            with self.subTest(mode=mode), support.TsaServer(mode, sleep=8) as server:
                timestamper = self.signing.timestamper_for(server.url)
                timestamper.total_seconds = 1.5
                started = time.monotonic()
                signed, info = self.seal(timestamper)
                elapsed = time.monotonic() - started
                self.assertEqual((info['level'], info['tsa']), ('B-B', 'failed:timeout'))
                self.assertLess(elapsed, 5, f'the seal took {elapsed:.1f} s against a 1.5 s deadline')
                self.assertTrue(support.validate(signed, self.cert)[1].valid)

    def test_a_body_that_stops_is_a_timeout_not_a_refusal(self):
        """Review 12: urllib3's ReadTimeoutError while the body is read is `timeout`."""
        with support.TsaServer('stall_body', sleep=4) as server:
            timestamper = self.signing.timestamper_for(server.url)
            timestamper.timeout = 1
            self.assertEqual(self.seal(timestamper)[1]['tsa'], 'failed:timeout')

    def test_the_default_deadline_is_thirty_seconds_and_the_documentation_says_so(self):
        self.assertEqual(self.signing.TSA_TOTAL_SECONDS, 30)
        self.assertEqual(self.signing.timestamper_for('https://tsa.example/x').total_seconds, 30)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs',
                               'scan-reports.md'), encoding='utf-8') as handle:
            text = ' '.join(handle.read().split())
        self.assertIn('30 seconds', text)
        self.assertNotIn('10 seconds at most', text)

    def test_a_netrc_entry_is_never_sent_to_the_server(self):
        """Review 6: without credentials of its own the client still passes an `AuthBase`, so requests does not read
        `.netrc`, and a `default` entry does not reach a plain http server."""
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as home:
            netrc = os.path.join(home, 'netrc')
            with open(netrc, 'w', encoding='utf-8') as handle:
                handle.write('default login netrc-user password netrc-Canary-Pw\n')
            os.chmod(netrc, 0o600)
            with patch.dict(os.environ, {'NETRC': netrc, 'HOME': home}), support.TsaServer('ok') as server:
                signed, info = self.seal(self.signing.timestamper_for(server.url))
        self.assertEqual(info['tsa'], 'ok')
        self.assertNotIn('Authorization', server.requests[0][1])

    def test_an_address_with_a_user_name_is_refused_wherever_it_comes_from(self):
        """Review 6: `http://user:pass@host/` would become Basic credentials over plain http. Refused, nothing sent,
        also when the address comes from the environment."""
        from unittest.mock import patch
        with support.TsaServer('ok') as server:
            with_login = server.url.replace('http://', 'http://user:pass@')
            self.assertEqual(self.seal(self.signing.timestamper_for(with_login))[1]['tsa'], 'failed:refused')
            with patch.dict(os.environ, {'SCAN_REPORT_TSA_URL': with_login}):
                timestamper, host = self.signing.configured_timestamper()
                self.assertEqual(host, '127.0.0.1', 'the host is the name without the login')
                self.assertEqual(self.seal(timestamper)[1]['tsa'], 'failed:refused')
            self.assertEqual(server.requests, [])

    def test_the_address_is_checked_before_every_request(self):
        """Review 7: a loopback address (an environment value is never checked at save time) and a name that now
        resolves to the metadata address are refused before anything is sent."""
        from unittest.mock import patch
        self.address_patch.stop()
        self.addCleanup(self.address_patch.start)
        with support.TsaServer('ok') as server:
            self.assertEqual(self.seal(self.signing.timestamper_for(server.url))[1]['tsa'], 'failed:refused')
            self.assertEqual(server.requests, [])
        answer = [(2, 1, 6, '', ('169.254.169.254', 80))]
        with patch('services.integrations.netcheck.socket.getaddrinfo', return_value=answer) as resolver:
            self.assertEqual(self.seal(self.signing.timestamper_for('http://tsa.example/tsa'))[1]['tsa'],
                             'failed:refused')
        self.assertTrue(resolver.called)

    def test_the_test_button_checks_the_address_too(self):
        from unittest.mock import patch
        self.address_patch.stop()
        self.addCleanup(self.address_patch.start)
        with support.TsaServer('ok') as server:
            timestamper = self.signing.timestamper_for(server.url)
            _signed, info = self.signing._sign_with_tsa(
                self.signing._test_document('en'), material=self.material, report_no='TEST', language='en',
                site_name='S', verify_url='https://x/v', now=None, timestamper=timestamper,
                tsa_host=timestamper.host)
            self.assertEqual(info['tsa'], 'failed:refused')
            self.assertEqual(server.requests, [])

    def test_the_settings_name_the_server(self):
        settings = self.app.config['SETTINGS_SERVICE']
        self.assertEqual(self.signing.configured_timestamper(), (None, None))
        settings.set('SCAN_REPORT_TSA_URL', 'https://tsa.example/tsr')
        timestamper, host = self.signing.configured_timestamper()
        self.assertEqual(host, 'tsa.example')
        self.assertIsNone(timestamper.auth)


@unittest.skipUnless(os.environ.get('RPT03_MEASURE'), 'measurement: set RPT03_MEASURE=1 to run it')
class MeasureTestCase(_SigningBase):
    """Plan 3.3: the time and memory a seal adds, on reports of 100, 1,000 and 2,500 rows (printed, not asserted
    beyond a generous bound)."""

    def test_measure(self):
        import datetime as dt
        from models.native import NativeFinding, NativeFindingObservation
        from services import scan_report_service as svc
        made = len(self.data(detail='0')[1]['findings'])      # the sample world's own findings count too
        lines = []
        for target in (100, 1000, 2500):
            rows = []
            for n in range(made, target):
                rows.append(NativeFinding(test_id=self.test.id, title=f'CWE-89: SQL Injection #{n} ğüş',
                                          severity=('Critical', 'High', 'Medium', 'Low')[n % 4], active=True,
                                          date=dt.date(2026, 8, 11), created=dt.datetime(2026, 8, 11, 12, 0),
                                          file_path=f'src/F{n}.java', line=n + 1))
            self.db.session.add_all(rows)
            self.db.session.flush()
            for row in rows:
                self.db.session.add(NativeFindingObservation(
                    test_import_id=self.new_import.id, finding_id=row.id, test_id=self.test.id,
                    environment_id=self.env.id, scan_tool_id=self.fortify.id, outcome='seen_unchanged',
                    scan_date=dt.date(2026, 8, 11)))
            self.db.session.commit()
            made = target
            _report, data = self.data(detail='0')
            pdf = svc.render_pdf(data, 'en')
            tracemalloc.start()
            started = time.perf_counter()
            signed, _info = self.sealed(pdf)
            elapsed = time.perf_counter() - started
            _current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            lines.append(f'{len(data["findings"])} rows: PDF {len(pdf)} bytes, sealed {len(signed)} bytes '
                         f'(+{len(signed) - len(pdf)}), seal {elapsed:.3f} s, peak traced memory {peak / 1048576:.1f} MiB')
            self.assertLess(elapsed, 30)
        print('\nRPT-03 seal measurement:\n' + '\n'.join(lines))


if __name__ == '__main__':
    unittest.main()
