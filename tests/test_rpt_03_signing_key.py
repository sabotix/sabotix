"""RPT-03 part 1: the scan reports' signing key (services/scan_report_signing.py, the Electronic seal card).

Every key is generated here, per run (`tests/rpt_03_support.py`); none is in the repository. What is checked:
saving is checking (each refusal has its reason code and writes nothing); a saved key is two write-only rows and an
open certificate summary, with its audit row in the same transaction saying `***`; the password comes from the form,
else the environment, else none; replacing and removing are audited; only an admin changes the key; and no log line,
audit detail, page or JSON answer ever carries the key, its base64 or its password.
"""
import base64
import logging
import os
import sys
import unittest
from datetime import timedelta
from io import BytesIO
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests import rpt_03_support as support  # noqa: E402

KEYS = ('SCAN_REPORT_SIGNING_PKCS12', 'SCAN_REPORT_SIGNING_PASSWORD', 'SCAN_REPORT_SIGNING_CERT_INFO')


class ReasonCodeTestCase(unittest.TestCase):
    """`load_signing_key` needs no database: each refusal is a code, never a part of the key."""

    def reason(self, data, password=support.PASSWORD, **kw):
        from services import scan_report_signing as signing
        with self.assertRaises(signing.SigningKeyError) as caught:
            signing.load_signing_key(data, password, **kw)
        self.assertEqual(str(caught.exception), caught.exception.reason)
        return caught.exception.reason

    def test_a_good_key_opens_and_shows_only_its_certificate(self):
        from services import scan_report_signing as signing
        data, cert = support.make_signing_pkcs12()
        material = signing.load_signing_key(data, support.PASSWORD)
        summary = material.summary
        self.assertEqual(summary.subject['cn'], 'SecOps Test Seal Ağrı')
        self.assertEqual(summary.key_type, 'rsa-2048')
        self.assertTrue(summary.self_signed)
        self.assertEqual(summary.chain_length, 1)
        self.assertEqual(summary.serial, format(cert.serial_number, 'X'))
        import hashlib
        self.assertEqual(summary.fingerprint_sha256, hashlib.sha256(support.der(cert)).hexdigest())
        self.assertEqual(set(summary.as_dict()), {'subject', 'issuer', 'serial', 'not_before', 'not_after',
                                                 'fingerprint_sha256', 'key_type', 'self_signed', 'chain_length',
                                                 'warnings'})
        # The key stays in a closure: neither repr nor the slots show it.
        self.assertNotIn(support.PASSWORD, repr(material))
        with self.assertRaises(TypeError):
            vars(material)
        self.assertEqual(sorted(type(material).__slots__), ['_signer', 'source', 'summary'])

    def test_ec_keys_and_a_chain_are_accepted(self):
        from services import scan_report_signing as signing
        self.assertEqual(signing.load_signing_key(support.make_signing_pkcs12(key='ec')[0],
                                                  support.PASSWORD).summary.key_type, 'ec-p256')
        chained = signing.load_signing_key(support.make_signing_chain()[0], support.PASSWORD).summary
        self.assertEqual(chained.chain_length, 2)
        self.assertFalse(chained.self_signed)

    def test_every_refusal_has_its_reason(self):
        now = support._now()
        good, _cert = support.make_signing_pkcs12()
        self.assertEqual(self.reason(b''), 'empty')
        self.assertEqual(self.reason(b'x' * (64 * 1024 + 1)), 'too_long')
        self.assertEqual(self.reason(b'not a pkcs12 file at all'), 'not_pkcs12')
        self.assertEqual(self.reason(good, 'wrong password'), 'wrong_password')
        self.assertEqual(self.reason(good, None), 'wrong_password')
        self.assertEqual(self.reason(good, 'x' * 513), 'password_invalid')
        self.assertEqual(self.reason(good, 'line\nbreak'), 'password_invalid')
        self.assertEqual(self.reason(support.make_certificate_only_pkcs12()), 'no_private_key')
        for kind in ('dsa', 'ed25519', 'ec-k256'):
            with self.subTest(kind=kind):
                self.assertEqual(self.reason(support.make_signing_pkcs12(key=kind)[0]), 'unsupported_key')
        self.assertEqual(self.reason(support.make_signing_pkcs12(bits=1024)[0]), 'unsupported_key')
        expired = support.make_signing_pkcs12(not_before=now - timedelta(days=30), not_after=now - timedelta(days=1))
        self.assertEqual(self.reason(expired[0]), 'expired')
        self.assertEqual(self.reason(support.make_signing_pkcs12(not_before=now + timedelta(days=2))[0]),
                         'not_yet_valid')
        self.assertEqual(self.reason(support.make_signing_pkcs12(key_usage='encipher')[0]), 'key_usage')

    def test_a_certificate_for_another_purpose_is_refused_and_a_signing_purpose_is_accepted(self):
        """Review 4: a TLS certificate exported as .pfx has key usage digitalSignature and an extended key usage of
        serverAuth; Acrobat refuses its signatures, so it is refused here, with its own reason."""
        from services import scan_report_signing as signing
        server, client, email = '1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.4'
        self.assertEqual(self.reason(support.make_signing_pkcs12(eku=[server, client])[0]), 'extended_key_usage')
        self.assertEqual(self.reason(support.make_signing_pkcs12(eku=[server])[0]), 'extended_key_usage')
        for eku in (['1.3.6.1.4.1.311.10.3.12'], ['2.5.29.37.0'], [email], ['1.2.840.113583.1.1.5'],
                    [server, email], None):
            with self.subTest(eku=eku):
                self.assertEqual(signing.load_signing_key(support.make_signing_pkcs12(eku=eku)[0],
                                                          support.PASSWORD).summary.key_type, 'rsa-2048')

    def test_the_test_seal_applies_the_same_purpose_rule(self):
        """Review 4: pyHanko's own validation accepts any purpose, and does not look at the policy at all when the
        signer's certificate is the trust root, which is the Test button's case."""
        from services import scan_report_signing as signing
        pdf = support.minimal_pdf()
        data, cert = support.make_signing_pkcs12(eku=['1.3.6.1.5.5.7.3.1'])
        with self.assertRaises(signing.SigningKeyError) as caught:
            signing.validate(support.sign_without_checks(pdf, data), support.der(cert))
        self.assertEqual(caught.exception.reason, 'extended_key_usage')
        for eku in (['1.3.6.1.4.1.311.10.3.12'], ['1.2.840.113583.1.1.5'], ['1.3.6.1.5.5.7.3.4'], None):
            with self.subTest(eku=eku):
                data, cert = support.make_signing_pkcs12(eku=eku)
                status = signing.validate(support.sign_without_checks(pdf, data), support.der(cert))
                self.assertTrue(status.intact and status.valid and status.trusted)

    def test_a_file_that_asks_for_too_many_iterations_is_refused_before_the_password_is_tried(self):
        """Review 9: the PBKDF2 and the MAC counts are in the file; a small file can ask for hours of work."""
        import time
        from services import scan_report_signing as signing
        self.assertEqual(signing.SIGNING_PKCS12_MAX_ITERATIONS, 1_000_000)
        fine, _cert = support.make_pkcs12_with_iterations(kdf_rounds=100_000)
        self.assertEqual(signing.load_signing_key(fine, support.PASSWORD).summary.key_type, 'rsa-2048')
        cases = {'PBKDF2 1.1 million': support.make_pkcs12_with_iterations(kdf_rounds=1_100_000)[0],
                 'MAC 5 million': support.make_pkcs12_with_iterations(mac_iterations=5_000_000)[0],
                 'MAC 2 billion': support.make_pkcs12_with_iterations(mac_iterations=2_000_000_000)[0]}
        for name, data in cases.items():
            with self.subTest(case=name):
                started = time.monotonic()
                self.assertEqual(self.reason(data), 'too_many_iterations')
                self.assertEqual(self.reason(data, 'wrong password'), 'too_many_iterations')
                self.assertLess(time.monotonic() - started, 2, 'refused without working through the count')

    def test_no_certificate_and_a_certificate_of_another_key_are_refused(self):
        from cryptography.hazmat.primitives.serialization import pkcs12
        from services import scan_report_signing as signing
        data, cert = support.make_signing_pkcs12()
        key, _cert, _extra = pkcs12.load_key_and_certificates(data, support.PASSWORD.encode('utf-8'))
        other_cert = support.make_signing_pkcs12()[1]
        with patch.object(pkcs12, 'load_key_and_certificates', return_value=(key, None, [])):
            self.assertEqual(self.reason(data), 'no_certificate')
        with patch.object(pkcs12, 'load_key_and_certificates', return_value=(key, other_cert, [])):
            self.assertEqual(self.reason(data), 'key_mismatch')
        self.assertIsNotNone(signing.REASON_TEXT['key_mismatch'])

    def test_a_certificate_without_key_usage_is_accepted_with_a_warning(self):
        from services import scan_report_signing as signing
        summary = signing.load_signing_key(support.make_signing_pkcs12(key_usage='none')[0],
                                           support.PASSWORD).summary
        self.assertEqual(summary.warnings, ('no_key_usage',))

    def test_a_key_without_password_opens_without_one(self):
        from services import scan_report_signing as signing
        data, _cert = support.make_signing_pkcs12(password=None)
        self.assertEqual(signing.load_signing_key(data, None).summary.key_type, 'rsa-2048')

    def test_every_reason_has_a_text_and_a_refusal_sentence(self):
        from services import scan_report_signing as signing
        self.assertEqual(set(signing.REASON_TEXT), set(signing.REFUSAL_MSGIDS))
        refused = signing.SigningRefused('expired')
        self.assertIn('expired', str(refused))
        self.assertEqual(refused.i18n['msgid'], signing.REFUSAL_MSGIDS['expired'])


class _AppBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        from models.dashboard import User
        for uid, role in (('seal-admin', 'admin'), ('seal-secadmin', 'sec_admin'), ('seal-user', 'user')):
            user = User(id=uid, name=uid.replace('-', ' ').title(), email=f'{uid}@example.com')
            user.role = role
            user.locale = 'en'
            db.session.add(user)
        db.session.commit()
        self.admin = db.session.get(User, 'seal-admin')
        patcher = patch.dict(os.environ, {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key in KEYS:
            os.environ.pop(key, None)

    def actor(self):
        from utils.audit import human_actor
        return human_actor(self.admin)

    def rows(self):
        from models import SystemSetting
        self.db.session.rollback()
        return {row.key: row for row in self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(KEYS))}

    def audits(self, prefix='scan_report_signing_key'):
        from models.dashboard import AuditLog
        self.db.session.rollback()
        return (self.db.session.query(AuditLog).filter(AuditLog.action.like(f'{prefix}%'))
                .order_by(AuditLog.id).all())

    def client_as(self, uid):
        """A client signed in as `uid`."""
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client


class InstallTestCase(_AppBase):

    def test_saving_writes_two_secret_rows_an_open_summary_and_one_audit_row(self):
        from services import scan_report_signing as signing
        data, cert = support.make_signing_pkcs12()
        result = signing.install_signing_key(data, support.PASSWORD, actor=self.actor())
        rows = self.rows()
        self.assertEqual(set(rows), set(KEYS))
        self.assertTrue(rows['SCAN_REPORT_SIGNING_PKCS12'].is_secret)
        self.assertTrue(rows['SCAN_REPORT_SIGNING_PASSWORD'].is_secret)
        self.assertFalse(rows['SCAN_REPORT_SIGNING_CERT_INFO'].is_secret)
        self.assertEqual(base64.b64decode(rows['SCAN_REPORT_SIGNING_PKCS12'].value), data)
        import json
        info = json.loads(rows['SCAN_REPORT_SIGNING_CERT_INFO'].value)
        self.assertEqual(info['fingerprint_sha256'], result.summary.fingerprint_sha256)
        self.assertEqual(info['password'], 'typed')
        self.assertIn('Seal Admin', info['installed_by'])
        self.assertNotIn(support.PASSWORD, rows['SCAN_REPORT_SIGNING_CERT_INFO'].value)
        audits = self.audits()
        self.assertEqual([a.action for a in audits], ['scan_report_signing_key_installed'])
        detail = audits[0].detail
        self.assertIn('SCAN_REPORT_SIGNING_PKCS12=***', detail)
        self.assertIn('SCAN_REPORT_SIGNING_PASSWORD=***', detail)
        self.assertIn(result.summary.fingerprint_sha256, detail)
        self.assertNotIn(support.PASSWORD, detail)
        self.assertNotIn(rows['SCAN_REPORT_SIGNING_PKCS12'].value[:24], detail)
        # Installed: the queue opens it.
        material = signing.load_configured()
        self.assertEqual(material.summary.fingerprint_sha256, result.summary.fingerprint_sha256)
        self.assertTrue(signing.is_configured())

    def test_a_refused_key_writes_nothing(self):
        from services import scan_report_signing as signing
        data, _cert = support.make_signing_pkcs12()
        now = support._now()
        for bad, password in ((data, 'wrong'), (b'junk', 'x'),
                              (support.make_signing_pkcs12(not_before=now - timedelta(days=9),
                                                           not_after=now - timedelta(days=1))[0], support.PASSWORD),
                              (support.make_signing_pkcs12(key='dsa')[0], support.PASSWORD)):
            with self.assertRaises(signing.SigningKeyError):
                signing.install_signing_key(bad, password, actor=self.actor())
        self.assertEqual(self.rows(), {})
        self.assertEqual(self.audits(), [])
        self.assertFalse(signing.is_configured())
        self.assertIsNone(signing.load_configured())

    def test_a_refused_replacement_keeps_the_installed_key(self):
        from services import scan_report_signing as signing
        data, _cert = support.make_signing_pkcs12()
        first = signing.install_signing_key(data, support.PASSWORD, actor=self.actor())
        with self.assertRaises(signing.SigningKeyError):
            signing.install_signing_key(support.make_signing_pkcs12()[0], 'wrong', actor=self.actor())
        self.assertEqual(signing.load_configured().summary.fingerprint_sha256, first.summary.fingerprint_sha256)

    def test_replacing_names_both_fingerprints(self):
        from services import scan_report_signing as signing
        first = signing.install_signing_key(support.make_signing_pkcs12()[0], support.PASSWORD, actor=self.actor())
        second = signing.install_signing_key(support.make_signing_pkcs12(key='ec')[0], support.PASSWORD,
                                             actor=self.actor())
        self.assertEqual(second.replaced['fingerprint_sha256'], first.summary.fingerprint_sha256)
        audits = self.audits()
        self.assertEqual([a.action for a in audits],
                         ['scan_report_signing_key_installed', 'scan_report_signing_key_replaced'])
        self.assertIn(first.summary.fingerprint_sha256, audits[1].detail)
        self.assertIn(second.summary.fingerprint_sha256, audits[1].detail)
        self.assertEqual(signing.load_configured().summary.key_type, 'ec-p256')

    def test_an_empty_password_field_tries_the_environment_then_none(self):
        from services import scan_report_signing as signing
        data, _cert = support.make_signing_pkcs12(password='from-env')
        os.environ['SCAN_REPORT_SIGNING_PASSWORD'] = 'from-env'
        result = signing.install_signing_key(data, None, actor=self.actor())
        self.assertEqual(result.password_source, 'environment')
        self.assertNotIn('SCAN_REPORT_SIGNING_PASSWORD', self.rows())   # the environment's is read
        self.assertIsNotNone(signing.load_configured())
        # A key without a password: an empty row keeps the environment's password from being tried.
        bare, _cert = support.make_signing_pkcs12(password=None)
        result = signing.install_signing_key(bare, '', actor=self.actor())
        self.assertEqual(result.password_source, 'none')
        self.assertEqual(self.rows()['SCAN_REPORT_SIGNING_PASSWORD'].value, '')
        self.assertIsNotNone(signing.load_configured())
        # Neither opens: nothing is written, and the key before stays.
        os.environ['SCAN_REPORT_SIGNING_PASSWORD'] = 'not-it'
        with self.assertRaises(signing.SigningKeyError) as caught:
            signing.install_signing_key(data, None, actor=self.actor())
        self.assertEqual(caught.exception.reason, 'wrong_password')
        self.assertEqual(signing.load_configured().summary.fingerprint_sha256, result.summary.fingerprint_sha256)

    def test_a_key_from_the_environment_signs_and_the_database_overrides_it(self):
        from services import scan_report_signing as signing
        env_data, _cert = support.make_signing_pkcs12(password='env-pw')
        os.environ['SCAN_REPORT_SIGNING_PKCS12'] = base64.b64encode(env_data).decode('ascii')
        os.environ['SCAN_REPORT_SIGNING_PASSWORD'] = 'env-pw'
        material = signing.load_configured()
        self.assertEqual(material.source, 'environment')
        status = signing.certificate_status()
        self.assertEqual((status['source'], status['state']), ('environment', 'ok'))
        db_result = signing.install_signing_key(support.make_signing_pkcs12()[0], support.PASSWORD,
                                                actor=self.actor())
        self.assertEqual(signing.load_configured().summary.fingerprint_sha256, db_result.summary.fingerprint_sha256)
        # Removing the database's key leaves the environment's.
        signing.remove_signing_key(actor=self.actor())
        self.assertEqual(signing.load_configured().source, 'environment')
        self.assertIsNone(signing.remove_signing_key(actor=self.actor()))

    def test_an_unusable_key_in_the_environment_is_said_on_the_card_and_refuses_signing(self):
        from services import scan_report_signing as signing
        env_data, _cert = support.make_signing_pkcs12(password='env-pw')
        os.environ['SCAN_REPORT_SIGNING_PKCS12'] = base64.b64encode(env_data).decode('ascii')
        os.environ['SCAN_REPORT_SIGNING_PASSWORD'] = 'other'
        status = signing.certificate_status()
        self.assertEqual((status['state'], status['reason']), ('unusable', 'wrong_password'))
        with self.assertRaises(signing.SigningKeyError):
            signing.load_configured()
        os.environ['SCAN_REPORT_SIGNING_PKCS12'] = 'not base64 !!'
        self.assertEqual(signing.certificate_status()['reason'], 'unreadable')

    def test_a_rotation_between_the_two_reads_cannot_pair_the_old_file_with_the_new_password(self):
        """Review 5: the key and its password were read with two statements; a rotation committed between them gave
        the old file and the new password, and the report failed for good with `wrong_password`. One statement sees
        one snapshot."""
        from sqlalchemy import event, text
        from services import scan_report_signing as signing
        data_a, cert_a = support.make_signing_pkcs12(password='Rotation-pw-A')
        data_b, _cert_b = support.make_signing_pkcs12(password='Rotation-pw-B')
        signing.install_signing_key(data_a, 'Rotation-pw-A', actor=self.actor())
        self.db.session.rollback()
        fired = []

        def rotate(_conn, _cursor, statement, _parameters, _context, _executemany):
            if fired or 'system_setting' not in statement.lower() or not statement.lstrip().upper().startswith('SELECT'):
                return
            fired.append(statement)
            with self.db.engine.begin() as other:
                for key, value in (('SCAN_REPORT_SIGNING_PKCS12', base64.b64encode(data_b).decode('ascii')),
                                   ('SCAN_REPORT_SIGNING_PASSWORD', 'Rotation-pw-B')):
                    other.execute(text('UPDATE system_setting SET value = :value WHERE key = :key'),
                                  {'value': value, 'key': key})
        event.listen(self.db.engine, 'after_cursor_execute', rotate)
        try:
            material = signing.load_configured()
        finally:
            event.remove(self.db.engine, 'after_cursor_execute', rotate)
        self.assertTrue(fired, 'the rotation ran after the first read of the settings')
        import hashlib
        self.assertEqual(material.summary.fingerprint_sha256, hashlib.sha256(support.der(cert_a)).hexdigest())
        self.db.session.rollback()
        self.assertEqual(signing.load_configured().summary.fingerprint_sha256,
                         signing.load_signing_key(data_b, 'Rotation-pw-B').summary.fingerprint_sha256,
                         'the next read sees the new pair')

    def test_the_card_does_not_say_on_for_a_database_key_whose_environment_password_is_gone(self):
        """Review 8: a key saved with the password field empty uses the environment's password. When that secret is
        rotated or removed, every PDF report fails for good, and the card used to keep saying On."""
        from services import scan_report_signing as signing
        os.environ['SCAN_REPORT_SIGNING_PASSWORD'] = 'Env-only-pw'
        data, _cert = support.make_signing_pkcs12(password='Env-only-pw')
        result = signing.install_signing_key(data, None, actor=self.actor())
        self.assertEqual(result.password_source, 'environment')
        self.assertEqual(self.rows().get('SCAN_REPORT_SIGNING_PASSWORD'), None)
        card = signing.certificate_status()
        self.assertEqual((card['state'], card['source'], card['password_source']), ('ok', 'database', 'environment'))
        page = self.client_as('seal-admin').get('/config/settings/mail').get_data(as_text=True)
        self.assertIn('data-signing-state="ok"', page)
        self.assertIn('data-signing-password="environment"', page)
        del os.environ['SCAN_REPORT_SIGNING_PASSWORD']
        card = signing.certificate_status()
        self.assertEqual((card['state'], card['reason'], card['password_source']),
                         ('unusable', 'wrong_password', 'environment'))
        self.assertIsNotNone(card['info'], 'the saved certificate is still described')
        page = self.client_as('seal-admin').get('/config/settings/mail').get_data(as_text=True)
        self.assertIn('data-signing-state="unusable"', page)
        self.assertIn('data-signing-warning="unusable"', page)
        self.assertIn('the password does not open the file', page)
        self.assertIsNone(signing.warn_days_left())

    def test_the_card_names_a_typed_password(self):
        from services import scan_report_signing as signing
        signing.install_signing_key(support.make_signing_pkcs12()[0], support.PASSWORD, actor=self.actor())
        page = self.client_as('seal-admin').get('/config/settings/mail').get_data(as_text=True)
        self.assertIn('data-signing-password="typed"', page)
        self.assertNotIn(support.PASSWORD, page)

    def test_removing_the_database_key_says_when_the_environment_key_takes_over(self):
        """Review 8: Remove used to say reports are no longer sealed even when a key from the environment is used
        from then on."""
        from services import scan_report_signing as signing
        admin = self.client_as('seal-admin')
        signing.install_signing_key(support.make_signing_pkcs12()[0], support.PASSWORD, actor=self.actor())
        plain = admin.post('/config/scan-reports/signing-key/remove', follow_redirects=True).get_data(as_text=True)
        self.assertIn('Scan reports are no longer sealed.', plain)
        env_data, _cert = support.make_signing_pkcs12(password='env-pw')
        os.environ['SCAN_REPORT_SIGNING_PKCS12'] = base64.b64encode(env_data).decode('ascii')
        os.environ['SCAN_REPORT_SIGNING_PASSWORD'] = 'env-pw'
        signing.install_signing_key(support.make_signing_pkcs12()[0], support.PASSWORD, actor=self.actor())
        taken_over = admin.post('/config/scan-reports/signing-key/remove', follow_redirects=True).get_data(as_text=True)
        self.assertIn('The signing key from the environment is used from now on', taken_over)
        self.assertNotIn('Scan reports are no longer sealed.', taken_over)
        self.assertTrue(signing.is_configured())

    def test_removing_deletes_the_rows_with_an_audit_row(self):
        from services import scan_report_signing as signing
        installed = signing.install_signing_key(support.make_signing_pkcs12()[0], support.PASSWORD,
                                                actor=self.actor())
        removed = signing.remove_signing_key(actor=self.actor())
        self.assertEqual(removed['fingerprint_sha256'], installed.summary.fingerprint_sha256)
        self.assertEqual(self.rows(), {})
        audit = self.audits()[-1]
        self.assertEqual(audit.action, 'scan_report_signing_key_removed')
        self.assertIn('=***', audit.detail)
        self.assertFalse(signing.is_configured())

    def test_the_card_warns_thirty_days_before_expiry_and_says_expired_after(self):
        from services import scan_report_signing as signing
        now = support._now()
        # (valid since 100 days ago: the card opens the key now, and a clock earlier than not_before says not valid yet)
        signing.install_signing_key(support.make_signing_pkcs12(not_before=now - timedelta(days=100),
                                                                not_after=now + timedelta(days=20))[0],
                                    support.PASSWORD, actor=self.actor())
        status = signing.certificate_status(now=now)
        self.assertEqual(status['state'], 'expiring')
        self.assertIn(status['days_left'], (19, 20))
        self.assertEqual(signing.certificate_status(now=now - timedelta(days=15))['state'], 'ok')
        self.assertEqual(signing.certificate_status(now=now + timedelta(days=21))['state'], 'expired')
        self.assertIsNotNone(signing.warn_days_left(now=now))
        self.assertIsNone(signing.warn_days_left(now=now - timedelta(days=15)))
        with self.assertRaises(signing.SigningKeyError) as caught:
            signing.load_configured(now=now + timedelta(days=21))
        self.assertEqual(caught.exception.reason, 'expired')

    def test_the_test_seal_validates_a_key_with_a_chain_too(self):
        """Gap of the review: the Test button trusts the leaf as the only root; a leaf issued by a CA inside the
        PKCS#12 must pass as well."""
        from services import scan_report_signing as signing
        data, _leaf, _ca = support.make_signing_chain()
        installed = signing.install_signing_key(data, support.PASSWORD, actor=self.actor())
        self.assertFalse(installed.summary.self_signed)
        self.assertEqual(installed.summary.chain_length, 2)
        result = signing.test_sign(actor=self.actor(), language='en', site_name='Kurum', verify_url='https://x/v')
        self.assertTrue(result.ok, result)
        response = self.client_as('seal-admin').post('/config/scan-reports/signing-key/test', follow_redirects=True)
        self.assertIn('The test seal is valid', response.get_data(as_text=True))

    def test_the_test_seal_validates_stores_nothing_and_is_audited(self):
        from models import SystemSetting
        from models.native import NativeScanReport
        from services import scan_report_signing as signing
        self.assertEqual(signing.test_sign(actor=self.actor()).reason, 'empty')
        signing.install_signing_key(support.make_signing_pkcs12()[0], support.PASSWORD, actor=self.actor())
        settings_before = self.db.session.query(SystemSetting).count()
        result = signing.test_sign(actor=self.actor(), language='tr', site_name='Kurum', verify_url='https://x/v')
        self.assertTrue(result.ok, result)
        self.assertEqual(result.tsa, 'none')
        self.assertEqual(self.db.session.query(SystemSetting).count(), settings_before)
        self.assertEqual(self.db.session.query(NativeScanReport).count(), 0)
        tested = [a for a in self.audits() if a.action == 'scan_report_signing_key_tested']
        self.assertEqual(len(tested), 2)
        self.assertIn('failed:empty', tested[0].detail)
        self.assertIn('tested: ok', tested[1].detail)


class LeakTestCase(_AppBase):
    """Nothing of the key reaches a log record, an audit detail, a page or a JSON answer."""

    def test_no_log_audit_page_or_answer_carries_the_key_or_its_password(self):
        from models.dashboard import AuditLog
        password = 'Unique-Leak-Canary-Pw-7731'
        data, _cert = support.make_signing_pkcs12(password=password)
        canary = base64.b64encode(data).decode('ascii')[:24]
        admin = self.client_as('seal-admin')
        root = logging.getLogger()
        records = []

        class Catch(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage() + ' ' + (str(record.exc_info) if record.exc_info else ''))
        handler = Catch(level=logging.DEBUG)
        root.addHandler(handler)
        old_level = root.level
        root.setLevel(logging.DEBUG)
        try:
            refused = admin.post('/config/scan-reports/signing-key',
                                 data={'signing_pkcs12': (BytesIO(data), 'seal.p12'), 'signing_password': 'nope'},
                                 content_type='multipart/form-data', follow_redirects=True)
            saved = admin.post('/config/scan-reports/signing-key',
                               data={'signing_pkcs12': (BytesIO(data), 'seal.p12'), 'signing_password': password},
                               content_type='multipart/form-data', follow_redirects=True)
            tested = admin.post('/config/scan-reports/signing-key/test', follow_redirects=True)
            card = admin.get('/config/settings/mail')
            reveal = [admin.post('/config/settings/reveal', json={'key': key}) for key in KEYS]
            removed = admin.post('/config/scan-reports/signing-key/remove', follow_redirects=True)
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
        self.assertIn('the password does not open the file', refused.get_data(as_text=True))
        self.assertIn('The signing key was saved', saved.get_data(as_text=True))
        self.assertIn('The test seal is valid', tested.get_data(as_text=True))
        self.assertIn('The signing key was removed', removed.get_data(as_text=True))
        for response in reveal:
            self.assertEqual(response.status_code, 404)
        pages = [r.get_data(as_text=True) for r in (refused, saved, tested, card, removed, *reveal)]
        details = [a.detail or '' for a in self.db.session.query(AuditLog).all()]
        for text in pages + details + records:
            self.assertNotIn(password, text)
            self.assertNotIn(canary, text)

    def test_a_database_error_while_saving_logs_no_password_and_no_part_of_the_file(self):
        """RPT-03 review 1: a SQLAlchemy error's text carries the statement's parameters, which here are the password
        and the base64 of the PKCS#12. The log gets the error class and a reference, nothing else (the way
        `routes/integration_connections._save_failed` does it), and the page the reference."""
        from sqlalchemy.exc import OperationalError
        password = 'Unique-DbError-Canary-Pw-4408'
        data, _cert = support.make_signing_pkcs12(password=password)
        encoded = base64.b64encode(data).decode('ascii')
        canaries = (password, encoded[:24], encoded[-24:])
        error = OperationalError('INSERT INTO system_setting (key, value) VALUES (%(key)s, %(value)s)',
                                 {'key': 'SCAN_REPORT_SIGNING_PKCS12', 'value': encoded, 'password': password},
                                 Exception('server closed the connection unexpectedly'))
        for canary in canaries:
            self.assertIn(canary, str(error), 'the fixture must carry the secrets the way a real error does')
        formatter = logging.Formatter()
        records = []

        class Catch(logging.Handler):
            def emit(self, record):
                records.append(formatter.format(record) + ' ' + record.getMessage() + ' ' + str(record.args)
                               + ' ' + str(record.exc_info))
        handler = Catch(level=logging.DEBUG)
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            with patch('utils.audit.commit_audited_transaction', side_effect=error):
                page = self.client_as('seal-admin').post(
                    '/config/scan-reports/signing-key',
                    data={'signing_pkcs12': (BytesIO(data), 'seal.p12'), 'signing_password': password},
                    content_type='multipart/form-data', follow_redirects=True).get_data(as_text=True)
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
        for text in records + [page]:
            for canary in canaries:
                self.assertNotIn(canary, text)
        self.assertTrue(any('OperationalError' in line for line in records), 'the class is logged')
        self.assertIn('The signing key could not be saved (correlation ID: ', page)
        self.assertEqual(self.rows(), {})

    def test_the_settings_form_cannot_write_the_key_rows(self):
        from models import SystemSetting
        admin = self.client_as('seal-admin')
        admin.post('/config/settings/update', data={'active_category': 'mail',
                                                    'SCAN_REPORT_SIGNING_PKCS12': 'AAAA',
                                                    'SCAN_REPORT_SIGNING_PASSWORD': 'x',
                                                    'SCAN_REPORT_SIGNING_CERT_INFO': '{}'})
        self.db.session.rollback()
        self.assertEqual(self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(KEYS)).count(), 0)


class CardAndAccessTestCase(_AppBase):

    def upload(self, client, data, password=support.PASSWORD):
        return client.post('/config/scan-reports/signing-key',
                           data={'signing_pkcs12': (BytesIO(data), 'seal.p12'), 'signing_password': password},
                           content_type='multipart/form-data')

    def test_only_an_admin_changes_the_key(self):
        data, _cert = support.make_signing_pkcs12()
        for uid in ('seal-secadmin', 'seal-user'):
            with self.subTest(uid=uid):
                client = self.client_as(uid)
                self.assertEqual(self.upload(client, data).status_code, 302)
                self.assertEqual(self.rows(), {})
                client.post('/config/scan-reports/signing-key/test')
                client.post('/config/scan-reports/signing-key/remove')
        self.assertEqual(self.audits(), [])
        self.assertEqual(self.upload(self.client_as('seal-admin'), data).status_code, 302)
        self.assertEqual(set(self.rows()), set(KEYS))
        self.client_as('seal-secadmin').post('/config/scan-reports/signing-key/remove')
        self.assertEqual(set(self.rows()), set(KEYS))

    def test_the_card_shows_the_certificate_to_an_admin_and_read_only_to_a_sec_admin(self):
        off = self.client_as('seal-admin').get('/config/settings/mail').get_data(as_text=True)
        self.assertIn('id="scan-report-signing"', off)
        self.assertIn('data-signing-state="off"', off)
        self.assertIn('data-signing-form', off)
        data, cert = support.make_signing_pkcs12()
        self.upload(self.client_as('seal-admin'), data)
        page = self.client_as('seal-admin').get('/config/settings/mail').get_data(as_text=True)
        self.assertIn('data-signing-state="ok"', page)
        self.assertIn('SecOps Test Seal Ağrı', page)
        self.assertIn(format(cert.serial_number, 'X'), page)
        self.assertIn('data-signing-source="database"', page)
        self.assertIn('/config/scan-reports/signing-key/remove', page)
        self.assertIn('/config/scan-reports/signing-key/test', page)
        read_only = self.client_as('seal-secadmin').get('/config/settings/mail').get_data(as_text=True)
        self.assertIn('SecOps Test Seal Ağrı', read_only)
        self.assertIn('data-signing-readonly', read_only)
        self.assertNotIn('data-signing-form', read_only)

    def test_an_oversized_upload_answers_413_with_the_settings_page_and_saves_nothing(self):
        """Review 10: a 413 with a `Location` header is not followed by a browser; the page itself is the answer, with
        the refusal flashed on it. (CSRF protection has already parsed the form by the time the route compares the
        declared length, so what the check keeps out is the file's being stored.)"""
        response = self.upload(self.client_as('seal-admin'), b'x' * (64 * 1024 + 9 * 1024))
        self.assertEqual(response.status_code, 413)
        self.assertNotIn('Location', response.headers)
        page = response.get_data(as_text=True)
        self.assertIn('id="scan-report-signing"', page)
        self.assertIn('The signing key was not saved: the file is larger than 64 KB.', page)
        self.assertEqual(self.rows(), {})

    def test_a_refusal_is_flashed_as_its_reason_in_turkish(self):
        from models.dashboard import User
        user = self.db.session.get(User, 'seal-admin')
        user.locale = 'tr'
        self.db.session.commit()
        client = self.client_as('seal-admin')
        data, _cert = support.make_signing_pkcs12()
        page = client.post('/config/scan-reports/signing-key',
                           data={'signing_pkcs12': (BytesIO(data), 'seal.p12'), 'signing_password': 'nope'},
                           content_type='multipart/form-data', follow_redirects=True).get_data(as_text=True)
        self.assertIn('İmza anahtarı kaydedilmedi', page)
        self.assertEqual(self.rows(), {})


if __name__ == '__main__':
    unittest.main()
